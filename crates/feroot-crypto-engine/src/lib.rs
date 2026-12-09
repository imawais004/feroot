//! Core Quantum-Resistant Cryptographic Engine built on OpenSSL 3.5 LTS.
//!
//! Provides:
//! - Isolated RAII FFI boundary to OpenSSL 3.5 LTS (`ffi`)
//! - Pure ECC, NIST FIPS 204 ML-DSA, NIST FIPS 205 SLH-DSA profiles (`profiles`)
//! - RFC 10073 Composite ML-DSA hybrid signature & key codec (`composite`)
//! - X.509v3 Catalyst / ITU-T X.509 §9.8 alternative extensions (`catalyst`)
//! - AES-256-GCM envelope encryption at rest (`envelope`)
//! - Hardened TLS 1.3 hybrid PQ transport configuration (`tls`)
//! - High-level X.509v3 certificate issuance (`x509_builder`)

pub mod catalyst;
pub mod composite;
pub mod envelope;
pub mod error;
pub mod ffi;
pub mod profiles;
pub mod tls;
pub mod x509_builder;

#[cfg(test)]
mod tests {
    use super::*;
    use crate::composite::{sign_composite, verify_composite, CompositeSuite};
    use crate::envelope::{
        open_envelope, rotate_envelope_kek, seal_envelope, EnvelopeContext, EphemeralDek,
        KekWrapper, AES256_KEY_LEN,
    };
    use crate::error::CryptoError;
    use crate::profiles::{CertificateProfile, KeyUsagePolicy};
    use aes_gcm::{
        aead::{Aead, KeyInit},
        Aes256Gcm, Nonce,
    };
    use rand::RngCore;
    use std::collections::HashMap;

    struct TestKekWrapper {
        active: String,
        keys: HashMap<String, [u8; AES256_KEY_LEN]>,
    }

    impl TestKekWrapper {
        fn new() -> Self {
            let mut keys = HashMap::new();
            keys.insert("kek-v1".into(), [0x11u8; AES256_KEY_LEN]);
            keys.insert("kek-v2".into(), [0x22u8; AES256_KEY_LEN]);
            Self {
                active: "kek-v1".into(),
                keys,
            }
        }
    }

    impl KekWrapper for TestKekWrapper {
        fn active_kek_id(&self) -> &str {
            &self.active
        }

        fn wrap_dek(
            &self,
            kek_id: &str,
            dek: &[u8; AES256_KEY_LEN],
        ) -> Result<Vec<u8>, CryptoError> {
            let kek = self
                .keys
                .get(kek_id)
                .ok_or_else(|| CryptoError::EnvelopeError("unknown KEK".into()))?;
            let cipher = Aes256Gcm::new_from_slice(kek).unwrap();
            let mut nonce = [0u8; 12];
            rand::rngs::OsRng.fill_bytes(&mut nonce);
            let ct = cipher.encrypt(Nonce::from_slice(&nonce), dek.as_ref()).unwrap();
            let mut out = nonce.to_vec();
            out.extend_from_slice(&ct);
            Ok(out)
        }

        fn unwrap_dek(
            &self,
            kek_id: &str,
            wrapped_dek: &[u8],
        ) -> Result<EphemeralDek, CryptoError> {
            let kek = self
                .keys
                .get(kek_id)
                .ok_or_else(|| CryptoError::EnvelopeError("unknown KEK".into()))?;
            let (nonce, ct) = wrapped_dek.split_at(12);
            let cipher = Aes256Gcm::new_from_slice(kek).unwrap();
            let pt = cipher
                .decrypt(Nonce::from_slice(nonce), ct)
                .map_err(|_| CryptoError::EnvelopeError("unwrap failed".into()))?;
            EphemeralDek::from_bytes(&pt)
        }
    }

    #[test]
    fn aes256_gcm_envelope_seal_open_aad_and_kek_rotation() {
        let mut kek = TestKekWrapper::new();
        let ctx = EnvelopeContext {
            table_name: "certificates",
            record_id: "serial-abc123",
            tenant_id: "tenant-prod",
        };
        let secret = b"sensitive-feroot-record-payload";
        let env = seal_envelope(&kek, &ctx, secret).expect("seal must succeed");
        let opened = open_envelope(&kek, &ctx, &env).expect("open must succeed");
        assert_eq!(opened, secret);

        // Tampering with AAD (cross-row swap) must fail authentication
        let wrong_ctx = EnvelopeContext {
            table_name: "certificates",
            record_id: "serial-OTHER",
            tenant_id: "tenant-prod",
        };
        assert!(open_envelope(&kek, &wrong_ctx, &env).is_err());

        // Rotate KEK from kek-v1 -> kek-v2 without re-encrypting ciphertext
        kek.active = "kek-v2".into();
        let rotated = rotate_envelope_kek(&kek, &env).expect("rotation must succeed");
        assert_eq!(rotated.kek_id, "kek-v2");
        assert_eq!(rotated.ciphertext, env.ciphertext);
        assert_eq!(open_envelope(&kek, &ctx, &rotated).unwrap(), secret);
    }

    #[test]
    fn rfc10073_key_usage_prohibits_encryption_bits() {
        let mut ku = KeyUsagePolicy::leaf_signature();
        assert!(ku
            .validate_for_profile(CertificateProfile::CompositeMlDsa65P384, false)
            .is_ok());

        ku.key_encipherment = true;
        assert!(ku
            .validate_for_profile(CertificateProfile::CompositeMlDsa65P384, false)
            .is_err());
    }

    #[test]
    fn composite_dual_verification_fails_closed_on_single_component_tamper() {
        let suite = CompositeSuite::MlDsa65EcdsaP384Sha512;
        let msg = b"TBSCertificate-sample";
        let sig = sign_composite(
            suite,
            msg,
            b"ctx",
            |m| Ok(m.to_vec()),
            |m| Ok(m.iter().rev().copied().collect()),
        )
        .unwrap();

        // Valid verification
        assert!(verify_composite(
            suite,
            msg,
            b"ctx",
            &sig,
            |m, s| if s == m { Ok(()) } else { Err(CryptoError::VerificationFailed("pqc".into())) },
            |m, s| {
                let rev: Vec<u8> = m.iter().rev().copied().collect();
                if s == rev.as_slice() {
                    Ok(())
                } else {
                    Err(CryptoError::VerificationFailed("ecdsa".into()))
                }
            }
        )
        .is_ok());

        // Failing classical component MUST fail the entire composite signature
        assert!(verify_composite(
            suite,
            msg,
            b"ctx",
            &sig,
            |_, _| Ok(()),
            |_, _| Err(CryptoError::VerificationFailed("tampered classical".into()))
        )
        .is_err());
    }

    #[cfg(feature = "openssl35-ffi")]
    #[test]
    fn openssl35_native_mldsa_slhdsa_and_ecdsa_sign_verify() {
        use crate::ffi::OsslEngine;
        use crate::profiles::AlgorithmSpec;

        let engine = OsslEngine::new(false).expect("OpenSSL 3.5 engine must initialize");
        let message = b"quantum-resistant-pki-payload";

        for alg in [
            AlgorithmSpec::EccP256,
            AlgorithmSpec::EccP384,
            AlgorithmSpec::Ed25519,
            AlgorithmSpec::MlDsa44,
            AlgorithmSpec::MlDsa65,
            AlgorithmSpec::MlDsa87,
            AlgorithmSpec::SlhDsaSha2_128s,
        ] {
            let key = engine.keygen(alg).expect("keygen must succeed");
            let spki = key.public_key_spki_der().expect("SPKI export must succeed");
            let pubkey = engine
                .import_public_key_spki(&spki, alg)
                .expect("SPKI import must succeed");
            let sig = engine.sign(&key, message).expect("sign must succeed");
            engine
                .verify(&pubkey, message, &sig)
                .expect("valid signature must verify");
            assert!(
                engine.verify(&pubkey, b"tampered", &sig).is_err(),
                "tampered message must fail verify for {alg:?}"
            );
        }
    }
}
