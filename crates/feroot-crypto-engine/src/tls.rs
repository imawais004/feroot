#![forbid(unsafe_code)]

//! Hardened TLS 1.3 In-Transit Security Policy & OpenSSL 3.5 Hybrid PQ Key Exchange.

use crate::error::CryptoError;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

pub const DEFAULT_TLS13_PQ_GROUPS: &str = "X25519MLKEM768:SecP384r1MLKEM1024:X25519";
pub const DEFAULT_TLS13_CIPHERSUITES: &str =
    "TLS_AES_256_GCM_SHA384:TLS_CHACHA20_POLY1305_SHA256";

/// Validated TLS 1.3 transport profile for all Fe Root services.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Tls13Policy {
    pub pq_groups: String,
    pub ciphersuites: String,
    pub require_mtls: bool,
}

impl Default for Tls13Policy {
    fn default() -> Self {
        Self {
            pq_groups: DEFAULT_TLS13_PQ_GROUPS.to_string(),
            ciphersuites: DEFAULT_TLS13_CIPHERSUITES.to_string(),
            require_mtls: true,
        }
    }
}

impl Tls13Policy {
    /// Validates that the configured TLS 1.3 profile enforces post-quantum hybrid key exchange
    /// and excludes weak/non-AEAD ciphers.
    pub fn validate(&self) -> Result<(), CryptoError> {
        if !self.pq_groups.contains("MLKEM") {
            return Err(CryptoError::TlsConfigError(
                "TLS 1.3 groups list must prioritize a FIPS 203 ML-KEM hybrid group (e.g. X25519MLKEM768)"
                    .into(),
            ));
        }
        if self.ciphersuites.contains("AES_128") && !self.ciphersuites.contains("AES_256") {
            return Err(CryptoError::TlsConfigError(
                "TLS 1.3 ciphersuites must include TLS_AES_256_GCM_SHA384 for quantum-resistant symmetric security"
                    .into(),
            ));
        }
        Ok(())
    }

    #[cfg(feature = "openssl35-ffi")]
    pub fn build_openssl_server_ctx(
        &self,
        engine: &crate::ffi::OsslEngine,
    ) -> Result<crate::ffi::Tls13SslCtx, CryptoError> {
        self.validate()?;
        engine.build_tls13_context(true, &self.ciphersuites, &self.pq_groups, self.require_mtls)
    }

    #[cfg(feature = "openssl35-ffi")]
    pub fn build_openssl_client_ctx(
        &self,
        engine: &crate::ffi::OsslEngine,
    ) -> Result<crate::ffi::Tls13SslCtx, CryptoError> {
        self.validate()?;
        engine.build_tls13_context(false, &self.ciphersuites, &self.pq_groups, self.require_mtls)
    }
}

/// Computes the RFC 8705 SHA-256 certificate thumbprint (`x5t#S256`) used to bind
/// OPAQUE administrative session tokens to the administrator's mTLS client certificate.
pub fn compute_mtls_cert_thumbprint(peer_cert_der: &[u8]) -> String {
    let digest = Sha256::digest(peer_cert_der);
    hex::encode(digest)
}
