#![forbid(unsafe_code)]

//! Certificate profile definitions, IANA/RFC OIDs, KeyUsage enforcement,
//! and RFC 5280 CSPRNG serial number generation.

use crate::error::CryptoError;
use const_oid::ObjectIdentifier;
use rand::RngCore;
use serde::{Deserialize, Serialize};

// ---------------------------------------------------------------------------
// Standard & Post-Quantum OIDs (FIPS 204 / FIPS 205 / RFC 9881 / RFC 10073)
// ---------------------------------------------------------------------------

/// Pure ML-DSA OIDs (NIST FIPS 204 / RFC 9881)
pub const OID_ML_DSA_44: ObjectIdentifier = ObjectIdentifier::new_unwrap("2.16.840.1.101.3.4.3.17");
pub const OID_ML_DSA_65: ObjectIdentifier = ObjectIdentifier::new_unwrap("2.16.840.1.101.3.4.3.18");
pub const OID_ML_DSA_87: ObjectIdentifier = ObjectIdentifier::new_unwrap("2.16.840.1.101.3.4.3.19");

/// Pure SLH-DSA OIDs (NIST FIPS 205)
pub const OID_SLH_DSA_SHA2_128S: ObjectIdentifier =
    ObjectIdentifier::new_unwrap("2.16.840.1.101.3.4.3.20");
pub const OID_SLH_DSA_SHA2_192S: ObjectIdentifier =
    ObjectIdentifier::new_unwrap("2.16.840.1.101.3.4.3.22");
pub const OID_SLH_DSA_SHA2_256S: ObjectIdentifier =
    ObjectIdentifier::new_unwrap("2.16.840.1.101.3.4.3.24");
pub const OID_SLH_DSA_SHAKE_256S: ObjectIdentifier =
    ObjectIdentifier::new_unwrap("2.16.840.1.101.3.4.3.30");

/// RFC 10073 Composite ML-DSA OIDs (pkix alg arc 1.3.6.1.5.5.7.6.*)
pub const OID_COMP_MLDSA44_ECDSA_P256_SHA256: ObjectIdentifier =
    ObjectIdentifier::new_unwrap("1.3.6.1.5.5.7.6.40");
pub const OID_COMP_MLDSA65_ECDSA_P384_SHA512: ObjectIdentifier =
    ObjectIdentifier::new_unwrap("1.3.6.1.5.5.7.6.46");
pub const OID_COMP_MLDSA87_ECDSA_P384_SHA512: ObjectIdentifier =
    ObjectIdentifier::new_unwrap("1.3.6.1.5.5.7.6.49");
pub const OID_COMP_MLDSA87_ECDSA_P521_SHA512: ObjectIdentifier =
    ObjectIdentifier::new_unwrap("1.3.6.1.5.5.7.6.54");

/// X.509v3 Catalyst / ITU-T X.509 §9.8 Alternative Signature Extensions
pub const OID_EXT_SUBJECT_ALT_PUBLIC_KEY_INFO: ObjectIdentifier =
    ObjectIdentifier::new_unwrap("2.5.29.72");
pub const OID_EXT_ALT_SIGNATURE_ALGORITHM: ObjectIdentifier =
    ObjectIdentifier::new_unwrap("2.5.29.73");
pub const OID_EXT_ALT_SIGNATURE_VALUE: ObjectIdentifier =
    ObjectIdentifier::new_unwrap("2.5.29.74");

/// Classical ECDSA / EdDSA OIDs
pub const OID_ECDSA_WITH_SHA256: ObjectIdentifier =
    ObjectIdentifier::new_unwrap("1.2.840.10045.4.3.2");
pub const OID_ECDSA_WITH_SHA384: ObjectIdentifier =
    ObjectIdentifier::new_unwrap("1.2.840.10045.4.3.3");
pub const OID_ECDSA_WITH_SHA512: ObjectIdentifier =
    ObjectIdentifier::new_unwrap("1.2.840.10045.4.3.4");
pub const OID_ED25519: ObjectIdentifier = ObjectIdentifier::new_unwrap("1.3.101.112");

/// Native OpenSSL 3.5 LTS key/signature algorithm specifier.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum AlgorithmSpec {
    EccP256,
    EccP384,
    EccP521,
    Ed25519,
    MlDsa44,
    MlDsa65,
    MlDsa87,
    SlhDsaSha2_128s,
    SlhDsaSha2_192s,
    SlhDsaSha2_256s,
    SlhDsaShake256s,
}

impl AlgorithmSpec {
    /// OpenSSL 3.5 LTS canonical algorithm name passed to `EVP_PKEY_Q_keygen`.
    pub const fn openssl_name(self) -> &'static str {
        match self {
            Self::EccP256 | Self::EccP384 | Self::EccP521 => "EC",
            Self::Ed25519 => "ED25519",
            Self::MlDsa44 => "ML-DSA-44",
            Self::MlDsa65 => "ML-DSA-65",
            Self::MlDsa87 => "ML-DSA-87",
            Self::SlhDsaSha2_128s => "SLH-DSA-SHA2-128s",
            Self::SlhDsaSha2_192s => "SLH-DSA-SHA2-192s",
            Self::SlhDsaSha2_256s => "SLH-DSA-SHA2-256s",
            Self::SlhDsaShake256s => "SLH-DSA-SHAKE-256s",
        }
    }

    /// Named elliptic curve group for EC key generation (`EVP_PKEY_Q_keygen(..., "EC", curve)`).
    pub const fn ec_curve_name(self) -> Option<&'static str> {
        match self {
            Self::EccP256 => Some("P-256"),
            Self::EccP384 => Some("P-384"),
            Self::EccP521 => Some("P-521"),
            _ => None,
        }
    }

    /// Returns `true` for algorithms that perform internal hashing per FIPS/RFC spec
    /// and therefore require `NULL` digest in OpenSSL 3.5 `EVP_DigestSignInit_ex`.
    pub const fn requires_null_digest(self) -> bool {
        matches!(
            self,
            Self::Ed25519
                | Self::MlDsa44
                | Self::MlDsa65
                | Self::MlDsa87
                | Self::SlhDsaSha2_128s
                | Self::SlhDsaSha2_192s
                | Self::SlhDsaSha2_256s
                | Self::SlhDsaShake256s
        )
    }

    /// Classical digest name for ECDSA signatures.
    pub const fn digest_name(self) -> Option<&'static str> {
        match self {
            Self::EccP256 => Some("SHA256"),
            Self::EccP384 => Some("SHA384"),
            Self::EccP521 => Some("SHA512"),
            _ => None,
        }
    }

    pub const fn signature_oid(self) -> ObjectIdentifier {
        match self {
            Self::EccP256 => OID_ECDSA_WITH_SHA256,
            Self::EccP384 => OID_ECDSA_WITH_SHA384,
            Self::EccP521 => OID_ECDSA_WITH_SHA512,
            Self::Ed25519 => OID_ED25519,
            Self::MlDsa44 => OID_ML_DSA_44,
            Self::MlDsa65 => OID_ML_DSA_65,
            Self::MlDsa87 => OID_ML_DSA_87,
            Self::SlhDsaSha2_128s => OID_SLH_DSA_SHA2_128S,
            Self::SlhDsaSha2_192s => OID_SLH_DSA_SHA2_192S,
            Self::SlhDsaSha2_256s => OID_SLH_DSA_SHA2_256S,
            Self::SlhDsaShake256s => OID_SLH_DSA_SHAKE_256S,
        }
    }

    pub const fn is_post_quantum(self) -> bool {
        matches!(
            self,
            Self::MlDsa44
                | Self::MlDsa65
                | Self::MlDsa87
                | Self::SlhDsaSha2_128s
                | Self::SlhDsaSha2_192s
                | Self::SlhDsaSha2_256s
                | Self::SlhDsaShake256s
        )
    }
}

/// Supported Fe Root X.509 Certificate Profiles.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum CertificateProfile {
    EccP256,
    EccP384,
    Ed25519,
    MlDsa44,
    MlDsa65,
    MlDsa87,
    SlhDsaSha2_128s,
    SlhDsaSha2_256s,
    /// RFC 10073 Composite ML-DSA-44 + ECDSA P-256
    CompositeMlDsa44P256,
    /// RFC 10073 Composite ML-DSA-65 + ECDSA P-384 (Default Enterprise Hybrid)
    CompositeMlDsa65P384,
    /// RFC 10073 Composite ML-DSA-87 + ECDSA P-384
    CompositeMlDsa87P384,
    /// RFC 10073 Composite ML-DSA-87 + ECDSA P-521
    CompositeMlDsa87P521,
    /// X.509v3 Catalyst: ECDSA P-384 primary + ML-DSA-65 Alt extensions
    CatalystP384MlDsa65,
    /// X.509v3 Catalyst: ECDSA P-384 primary + SLH-DSA-SHA2-256s Alt extensions
    CatalystP384SlhDsa256s,
}

impl CertificateProfile {
    pub const fn oid(self) -> ObjectIdentifier {
        match self {
            Self::EccP256 => OID_ECDSA_WITH_SHA256,
            Self::EccP384 => OID_ECDSA_WITH_SHA384,
            Self::Ed25519 => OID_ED25519,
            Self::MlDsa44 => OID_ML_DSA_44,
            Self::MlDsa65 => OID_ML_DSA_65,
            Self::MlDsa87 => OID_ML_DSA_87,
            Self::SlhDsaSha2_128s => OID_SLH_DSA_SHA2_128S,
            Self::SlhDsaSha2_256s => OID_SLH_DSA_SHA2_256S,
            Self::CompositeMlDsa44P256 => OID_COMP_MLDSA44_ECDSA_P256_SHA256,
            Self::CompositeMlDsa65P384 => OID_COMP_MLDSA65_ECDSA_P384_SHA512,
            Self::CompositeMlDsa87P384 => OID_COMP_MLDSA87_ECDSA_P384_SHA512,
            Self::CompositeMlDsa87P521 => OID_COMP_MLDSA87_ECDSA_P521_SHA512,
            // Catalyst primary signature OID is classical ECDSA P-384; PQC OID lives in ext 2.5.29.73.
            Self::CatalystP384MlDsa65 | Self::CatalystP384SlhDsa256s => OID_ECDSA_WITH_SHA384,
        }
    }

    pub const fn is_composite(self) -> bool {
        matches!(
            self,
            Self::CompositeMlDsa44P256
                | Self::CompositeMlDsa65P384
                | Self::CompositeMlDsa87P384
                | Self::CompositeMlDsa87P521
        )
    }

    pub const fn is_catalyst(self) -> bool {
        matches!(
            self,
            Self::CatalystP384MlDsa65 | Self::CatalystP384SlhDsa256s
        )
    }

    pub const fn is_quantum_resistant(self) -> bool {
        !matches!(self, Self::EccP256 | Self::EccP384 | Self::Ed25519)
    }

    /// Maximum allowed validity days per profile policy.
    pub const fn max_validity_days(self, is_ca: bool) -> u32 {
        if is_ca {
            match self {
                Self::SlhDsaSha2_256s | Self::CatalystP384SlhDsa256s => 7300, // 20 years (Root CA)
                _ => 3650,                                                    // 10 years (Intermediate CA)
            }
        } else {
            398 // CA/B Forum & enterprise short-lived leaf ceiling
        }
    }
}

/// Bitmask representation of X.509 KeyUsage bits for strict RFC 10073 policy validation.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct KeyUsagePolicy {
    pub digital_signature: bool,
    pub non_repudiation: bool,
    pub key_encipherment: bool,
    pub data_encipherment: bool,
    pub key_agreement: bool,
    pub key_cert_sign: bool,
    pub crl_sign: bool,
    pub encipher_only: bool,
    pub decipher_only: bool,
}

impl KeyUsagePolicy {
    pub const fn leaf_signature() -> Self {
        Self {
            digital_signature: true,
            non_repudiation: false,
            key_encipherment: false,
            data_encipherment: false,
            key_agreement: false,
            key_cert_sign: false,
            crl_sign: false,
            encipher_only: false,
            decipher_only: false,
        }
    }

    pub const fn ca_signing() -> Self {
        Self {
            digital_signature: true,
            non_repudiation: false,
            key_encipherment: false,
            data_encipherment: false,
            key_agreement: false,
            key_cert_sign: true,
            crl_sign: true,
            encipher_only: false,
            decipher_only: false,
        }
    }

    /// Enforces RFC 10073 & FIPS 204/205 strict signature-only KeyUsage rules.
    pub fn validate_for_profile(
        &self,
        profile: CertificateProfile,
        is_ca: bool,
    ) -> Result<(), CryptoError> {
        if profile.is_quantum_resistant()
            && (self.key_encipherment
                || self.data_encipherment
                || self.key_agreement
                || self.encipher_only
                || self.decipher_only)
        {
            return Err(CryptoError::PolicyViolation(
                "RFC 10073 / FIPS 204-205 forbids encryption/keyAgreement keyUsage bits on PQC/Composite signature certificates".into(),
            ));
        }

        if !is_ca && (self.key_cert_sign || self.crl_sign) {
            return Err(CryptoError::PolicyViolation(
                "non-CA certificate cannot assert keyCertSign or cRLSign".into(),
            ));
        }

        if is_ca && !self.key_cert_sign {
            return Err(CryptoError::PolicyViolation(
                "CA certificate must assert keyCertSign".into(),
            ));
        }

        Ok(())
    }
}

/// Generates a positive 159-bit cryptographically random X.509 serial number (RFC 5280 §4.1.2.2).
pub fn generate_serial_number() -> [u8; 20] {
    let mut serial = [0u8; 20];
    rand::rngs::OsRng.fill_bytes(&mut serial);
    // Clear MSB so ASN.1 INTEGER is strictly positive; set bit 6 to guarantee >= 159 bits entropy.
    serial[0] &= 0x7F;
    serial[0] |= 0x40;
    serial
}
