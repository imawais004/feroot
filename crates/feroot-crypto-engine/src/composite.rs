#![forbid(unsafe_code)]

//! RFC 10073 Composite ML-DSA Hybrid Signature & Public Key Codec.
//!
//! Combines NIST FIPS 204 ML-DSA with classical ECDSA (P-256/P-384/P-521) into a single
//! atomic `SubjectPublicKeyInfo` and `signatureValue` governed by a composite PKIX OID
//! (`1.3.6.1.5.5.7.6.*`) with absent `AlgorithmIdentifier.parameters`.
//!
//! Security property: Provides Weak Non-Separability (WNS) via domain-separated pre-hashing:
//! `M' = Prefix || Domain || len(ctx) || ctx || PH(M)`
//! Both component signatures MUST verify; failure of either fails the entire verification.

use crate::error::CryptoError;
use crate::profiles::{
    AlgorithmSpec, CertificateProfile, OID_COMP_MLDSA44_ECDSA_P256_SHA256,
    OID_COMP_MLDSA65_ECDSA_P384_SHA512, OID_COMP_MLDSA87_ECDSA_P384_SHA512,
    OID_COMP_MLDSA87_ECDSA_P521_SHA512,
};
use const_oid::ObjectIdentifier;
use der::{asn1::BitString, Decode, Encode, Sequence};
use sha2::{Digest, Sha256, Sha512};

/// Fixed 32-byte RFC 10073 domain separation prefix ("CompositeAlgorithmSignatures2025").
pub const RFC10073_PREFIX: &[u8] = b"CompositeAlgorithmSignatures2025";

/// Supported RFC 10073 Composite ML-DSA + ECDSA suites.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CompositeSuite {
    MlDsa44EcdsaP256Sha256,
    MlDsa65EcdsaP384Sha512,
    MlDsa87EcdsaP384Sha512,
    MlDsa87EcdsaP521Sha512,
}

impl CompositeSuite {
    pub fn from_profile(profile: CertificateProfile) -> Result<Self, CryptoError> {
        match profile {
            CertificateProfile::CompositeMlDsa44P256 => Ok(Self::MlDsa44EcdsaP256Sha256),
            CertificateProfile::CompositeMlDsa65P384 => Ok(Self::MlDsa65EcdsaP384Sha512),
            CertificateProfile::CompositeMlDsa87P384 => Ok(Self::MlDsa87EcdsaP384Sha512),
            CertificateProfile::CompositeMlDsa87P521 => Ok(Self::MlDsa87EcdsaP521Sha512),
            _ => Err(CryptoError::UnsupportedAlgorithm(format!(
                "{profile:?} is not an RFC 10073 composite profile"
            ))),
        }
    }

    pub const fn oid(self) -> ObjectIdentifier {
        match self {
            Self::MlDsa44EcdsaP256Sha256 => OID_COMP_MLDSA44_ECDSA_P256_SHA256,
            Self::MlDsa65EcdsaP384Sha512 => OID_COMP_MLDSA65_ECDSA_P384_SHA512,
            Self::MlDsa87EcdsaP384Sha512 => OID_COMP_MLDSA87_ECDSA_P384_SHA512,
            Self::MlDsa87EcdsaP521Sha512 => OID_COMP_MLDSA87_ECDSA_P521_SHA512,
        }
    }

    pub const fn pqc_alg(self) -> AlgorithmSpec {
        match self {
            Self::MlDsa44EcdsaP256Sha256 => AlgorithmSpec::MlDsa44,
            Self::MlDsa65EcdsaP384Sha512 => AlgorithmSpec::MlDsa65,
            Self::MlDsa87EcdsaP384Sha512 | Self::MlDsa87EcdsaP521Sha512 => AlgorithmSpec::MlDsa87,
        }
    }

    pub const fn classical_alg(self) -> AlgorithmSpec {
        match self {
            Self::MlDsa44EcdsaP256Sha256 => AlgorithmSpec::EccP256,
            Self::MlDsa65EcdsaP384Sha512 | Self::MlDsa87EcdsaP384Sha512 => AlgorithmSpec::EccP384,
            Self::MlDsa87EcdsaP521Sha512 => AlgorithmSpec::EccP521,
        }
    }

    /// Computes RFC 10073 domain-separated signing input:
    /// `M' = Prefix || DomainOID_DER || len(ctx) || ctx || PH(M)`
    pub fn build_domain_separated_message(
        self,
        message: &[u8],
        context: &[u8],
    ) -> Result<Vec<u8>, CryptoError> {
        if context.len() > 255 {
            return Err(CryptoError::PolicyViolation(
                "RFC 10073 context string must be <= 255 bytes".into(),
            ));
        }

        let domain_der = self
            .oid()
            .to_der()
            .map_err(|e| CryptoError::Asn1Error(e.to_string()))?;

        let prehash: Vec<u8> = match self {
            Self::MlDsa44EcdsaP256Sha256 => Sha256::digest(message).to_vec(),
            Self::MlDsa65EcdsaP384Sha512
            | Self::MlDsa87EcdsaP384Sha512
            | Self::MlDsa87EcdsaP521Sha512 => Sha512::digest(message).to_vec(),
        };

        let mut out = Vec::with_capacity(
            RFC10073_PREFIX.len() + domain_der.len() + 1 + context.len() + prehash.len(),
        );
        out.extend_from_slice(RFC10073_PREFIX);
        out.extend_from_slice(&domain_der);
        out.push(context.len() as u8);
        out.extend_from_slice(context);
        out.extend_from_slice(&prehash);
        Ok(out)
    }
}

/// ASN.1 `CompositeSignaturePublicKey ::= SEQUENCE SIZE (2) OF BIT STRING`
#[derive(Debug, Clone, PartialEq, Eq, Sequence)]
pub struct CompositePublicKey {
    pub pqc_key: BitString,
    pub classical_key: BitString,
}

impl CompositePublicKey {
    pub fn new(pqc_key_bytes: &[u8], classical_key_bytes: &[u8]) -> Result<Self, CryptoError> {
        Ok(Self {
            pqc_key: BitString::from_bytes(pqc_key_bytes)
                .map_err(|e| CryptoError::Asn1Error(e.to_string()))?,
            classical_key: BitString::from_bytes(classical_key_bytes)
                .map_err(|e| CryptoError::Asn1Error(e.to_string()))?,
        })
    }

    pub fn to_der_bytes(&self) -> Result<Vec<u8>, CryptoError> {
        self.to_der()
            .map_err(|e| CryptoError::Asn1Error(e.to_string()))
    }

    pub fn from_der_bytes(bytes: &[u8]) -> Result<Self, CryptoError> {
        Self::from_der(bytes).map_err(|e| CryptoError::Asn1Error(e.to_string()))
    }
}

/// ASN.1 `CompositeSignatureValue ::= SEQUENCE SIZE (2) OF BIT STRING`
#[derive(Debug, Clone, PartialEq, Eq, Sequence)]
pub struct CompositeSignatureValue {
    pub pqc_sig: BitString,
    pub classical_sig: BitString,
}

impl CompositeSignatureValue {
    pub fn new(pqc_sig_bytes: &[u8], classical_sig_bytes: &[u8]) -> Result<Self, CryptoError> {
        Ok(Self {
            pqc_sig: BitString::from_bytes(pqc_sig_bytes)
                .map_err(|e| CryptoError::Asn1Error(e.to_string()))?,
            classical_sig: BitString::from_bytes(classical_sig_bytes)
                .map_err(|e| CryptoError::Asn1Error(e.to_string()))?,
        })
    }

    pub fn to_der_bytes(&self) -> Result<Vec<u8>, CryptoError> {
        self.to_der()
            .map_err(|e| CryptoError::Asn1Error(e.to_string()))
    }

    pub fn from_der_bytes(bytes: &[u8]) -> Result<Self, CryptoError> {
        Self::from_der(bytes).map_err(|e| CryptoError::Asn1Error(e.to_string()))
    }
}

/// Performs atomic RFC 10073 composite signing using caller-supplied PQC & classical signers
/// (which may be OpenSSL 3.5 software keys or PKCS #11 HSM handles).
pub fn sign_composite<Fp, Fc>(
    suite: CompositeSuite,
    message: &[u8],
    context: &[u8],
    sign_pqc: Fp,
    sign_classical: Fc,
) -> Result<CompositeSignatureValue, CryptoError>
where
    Fp: FnOnce(&[u8]) -> Result<Vec<u8>, CryptoError>,
    Fc: FnOnce(&[u8]) -> Result<Vec<u8>, CryptoError>,
{
    let m_prime = suite.build_domain_separated_message(message, context)?;
    let pqc_sig = sign_pqc(&m_prime)?;
    let classical_sig = sign_classical(&m_prime)?;
    CompositeSignatureValue::new(&pqc_sig, &classical_sig)
}

/// Performs fail-closed RFC 10073 composite verification.
/// Both component signatures MUST succeed; if either fails, verification returns an error.
pub fn verify_composite<Vp, Vc>(
    suite: CompositeSuite,
    message: &[u8],
    context: &[u8],
    sig: &CompositeSignatureValue,
    verify_pqc: Vp,
    verify_classical: Vc,
) -> Result<(), CryptoError>
where
    Vp: FnOnce(&[u8], &[u8]) -> Result<(), CryptoError>,
    Vc: FnOnce(&[u8], &[u8]) -> Result<(), CryptoError>,
{
    let m_prime = suite.build_domain_separated_message(message, context)?;
    let pqc_bytes = sig.pqc_sig.raw_bytes();
    let classical_bytes = sig.classical_sig.raw_bytes();

    // Evaluate both checks before returning to guarantee strict dual-verification semantics.
    let pqc_res = verify_pqc(&m_prime, pqc_bytes);
    let classical_res = verify_classical(&m_prime, classical_bytes);

    match (pqc_res, classical_res) {
        (Ok(()), Ok(())) => Ok(()),
        (Err(e), _) => Err(CryptoError::VerificationFailed(format!(
            "composite PQC component verification failed: {e}"
        ))),
        (_, Err(e)) => Err(CryptoError::VerificationFailed(format!(
            "composite classical component verification failed: {e}"
        ))),
    }
}
