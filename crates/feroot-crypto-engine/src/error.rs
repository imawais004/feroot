#![forbid(unsafe_code)]

use thiserror::Error;

#[derive(Debug, Error)]
pub enum CryptoError {
    #[error("OpenSSL 3.5 engine error: {0}")]
    OpenSsl(String),

    #[error("unsupported cryptographic algorithm or profile: {0}")]
    UnsupportedAlgorithm(String),

    #[error("certificate profile policy violation: {0}")]
    PolicyViolation(String),

    #[error("ASN.1 DER encoding/decoding failed: {0}")]
    Asn1Error(String),

    #[error("signature verification failed: {0}")]
    VerificationFailed(String),

    #[error("envelope encryption/decryption failed: {0}")]
    EnvelopeError(String),

    #[error("TLS 1.3 configuration error: {0}")]
    TlsConfigError(String),

    #[error("PKCS #11 key load failed for URI '{uri}': {reason}")]
    Pkcs11LoadError { uri: String, reason: String },

    #[error("internal random number generation failure")]
    RngFailure,
}
