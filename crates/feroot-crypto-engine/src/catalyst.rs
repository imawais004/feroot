#![forbid(unsafe_code)]

//! X.509v3 Catalyst / ITU-T X.509 §9.8 Alternative Signature Extensions.
//!
//! Embeds post-quantum key material and signatures inside non-critical X.509v3 extensions:
//! - `SubjectAltPublicKeyInfo` (`2.5.29.72`)
//! - `AltSignatureAlgorithm` (`2.5.29.73`)
//! - `AltSignatureValue` (`2.5.29.74`)
//!
//! Legacy classical verifiers ignore the non-critical extensions and verify the primary
//! ECDSA P-384 signature, while quantum-aware relying parties verify BOTH primary ECDSA
//! and secondary ML-DSA / SLH-DSA signatures over the canonicalized TBS payload.

use crate::error::CryptoError;
use crate::profiles::{
    AlgorithmSpec, OID_EXT_ALT_SIGNATURE_ALGORITHM, OID_EXT_ALT_SIGNATURE_VALUE,
    OID_EXT_SUBJECT_ALT_PUBLIC_KEY_INFO,
};
use der::{
    asn1::{BitString, OctetString},
    Decode, Encode, Sequence,
};
use spki::AlgorithmIdentifierOwned;
use x509_cert::ext::Extension;

/// Canonical X.509v3 Catalyst extension triplet.
#[derive(Debug, Clone)]
pub struct CatalystExtensions {
    pub subject_alt_public_key_info: Extension,
    pub alt_signature_algorithm: Extension,
    pub alt_signature_value: Extension,
}

/// Wrapper for ASN.1 `AltSignatureValue ::= BIT STRING` inside Extension.extnValue.
#[derive(Debug, Clone, PartialEq, Eq, Sequence)]
struct AltSigEnvelope {
    sig: BitString,
}

impl CatalystExtensions {
    /// Builds the two pre-signing Catalyst extensions (`2.5.29.72` and `2.5.29.73`)
    /// that must be embedded inside `TBSCertificate` BEFORE computing `altSignatureValue`.
    pub fn pre_sign_extensions(
        alt_spki_der: &[u8],
        alt_alg: AlgorithmSpec,
    ) -> Result<(Extension, Extension), CryptoError> {
        let alt_pk_ext = Extension {
            extn_id: OID_EXT_SUBJECT_ALT_PUBLIC_KEY_INFO,
            critical: false,
            extn_value: OctetString::new(alt_spki_der)
                .map_err(|e| CryptoError::Asn1Error(e.to_string()))?,
        };

        let alt_alg_id = AlgorithmIdentifierOwned {
            oid: alt_alg.signature_oid(),
            parameters: None,
        };
        let alt_alg_der = alt_alg_id
            .to_der()
            .map_err(|e| CryptoError::Asn1Error(e.to_string()))?;

        let alt_alg_ext = Extension {
            extn_id: OID_EXT_ALT_SIGNATURE_ALGORITHM,
            critical: false,
            extn_value: OctetString::new(alt_alg_der)
                .map_err(|e| CryptoError::Asn1Error(e.to_string()))?,
        };

        Ok((alt_pk_ext, alt_alg_ext))
    }

    /// Encodes the computed PQC signature into the non-critical `AltSignatureValue` (`2.5.29.74`)
    /// extension, which is appended to `TBSCertificate` before the primary ECDSA signature is made.
    pub fn build_alt_sig_extension(alt_signature_bytes: &[u8]) -> Result<Extension, CryptoError> {
        let bit_sig = BitString::from_bytes(alt_signature_bytes)
            .map_err(|e| CryptoError::Asn1Error(e.to_string()))?;
        let der_bytes = bit_sig
            .to_der()
            .map_err(|e| CryptoError::Asn1Error(e.to_string()))?;

        Ok(Extension {
            extn_id: OID_EXT_ALT_SIGNATURE_VALUE,
            critical: false,
            extn_value: OctetString::new(der_bytes)
                .map_err(|e| CryptoError::Asn1Error(e.to_string()))?,
        })
    }

    /// Extracts raw PQC signature bytes from an `AltSignatureValue` (`2.5.29.74`) extension.
    pub fn extract_alt_signature(ext: &Extension) -> Result<Vec<u8>, CryptoError> {
        if ext.extn_id != OID_EXT_ALT_SIGNATURE_VALUE {
            return Err(CryptoError::Asn1Error(
                "expected OID 2.5.29.74 (AltSignatureValue)".into(),
            ));
        }
        let bs = BitString::from_der(ext.extn_value.as_bytes())
            .map_err(|e| CryptoError::Asn1Error(e.to_string()))?;
        Ok(bs.raw_bytes().to_vec())
    }
}

/// Verifies a Catalyst hybrid certificate in dual mode:
/// 1. Primary classical signature over `full_tbs_der`
/// 2. Secondary PQC signature (`altSignatureValue`) over `pre_alt_tbs_der` (TBS without ext `2.5.29.74`)
pub fn verify_catalyst_dual<Vc, Vp>(
    full_tbs_der: &[u8],
    primary_sig: &[u8],
    pre_alt_tbs_der: &[u8],
    alt_sig: &[u8],
    verify_classical: Vc,
    verify_pqc: Vp,
) -> Result<(), CryptoError>
where
    Vc: FnOnce(&[u8], &[u8]) -> Result<(), CryptoError>,
    Vp: FnOnce(&[u8], &[u8]) -> Result<(), CryptoError>,
{
    verify_classical(full_tbs_der, primary_sig).map_err(|e| {
        CryptoError::VerificationFailed(format!("Catalyst primary classical verify failed: {e}"))
    })?;
    verify_pqc(pre_alt_tbs_der, alt_sig).map_err(|e| {
        CryptoError::VerificationFailed(format!("Catalyst alternative PQC verify failed: {e}"))
    })?;
    Ok(())
}
