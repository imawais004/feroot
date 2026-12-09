//! Dual-Mode Hardware Security Module (HSM) abstraction via PKCS #11.
//!
//! Supports:
//! 1. **Native PKCS #11 v3.2 + OpenSSL 3.5 `pkcs11-provider`**: Direct hardware signing for
//!    ECC (`CKM_ECDSA`), Ed25519 (`CKM_EDDSA`), ML-DSA (`CKM_ML_DSA`), and SLH-DSA (`CKM_SLH_DSA`),
//!    plus non-extractable HSM-resident AES-256 KEK wrapping (`CKM_AES_GCM`).
//! 2. **PKCS #11 v2.40 KEK-Wrapped Envelope Fallback**: Compatible with SoftHSM2 v2.6 / YubiHSM2
//!    where the Master KEK stays non-extractable in hardware and PQC private keys are unwrapped
//!    ephemerally in zeroized RAM only for the duration of a sign call.
//! 3. **Dev/Test Mock Provider** (`dev-soft-hsm` feature, strictly forbidden in `PKI_ENV=production`).

pub mod pkcs11_driver;
#[cfg(any(test, feature = "dev-soft-hsm"))]
pub mod soft_mock;

use feroot_config::{HsmConfig, HsmMode};
use feroot_crypto_engine::envelope::{EphemeralDek, KekWrapper, AES256_KEY_LEN};
use feroot_crypto_engine::error::CryptoError;
use feroot_crypto_engine::profiles::AlgorithmSpec;
use std::sync::Arc;
use thiserror::Error;

#[derive(Debug, Error)]
pub enum HsmError {
    #[error("PKCS #11 library initialization failed: {0}")]
    InitFailed(String),
    #[error("PKCS #11 session or authentication failed: {0}")]
    SessionError(String),
    #[error("HSM key handle not found: {0}")]
    KeyNotFound(String),
    #[error("HSM cryptographic operation failed: {0}")]
    OperationFailed(String),
    #[error("HSM configuration error: {0}")]
    ConfigError(String),
}

impl From<HsmError> for CryptoError {
    fn from(value: HsmError) -> Self {
        CryptoError::OpenSsl(value.to_string())
    }
}

/// Metadata identifying a signing key managed by the HSM.
#[derive(Debug, Clone)]
pub struct HsmKeyHandle {
    pub label: String,
    pub pkcs11_uri: String,
    pub algorithm: AlgorithmSpec,
}

/// Core hardware security module contract implemented by PKCS #11 drivers and test mocks.
pub trait HsmProvider: KekWrapper + Send + Sync {
    /// Returns the operating mode of this HSM backend.
    fn mode(&self) -> HsmMode;

    /// Signs `message` using the private key referenced by `handle`.
    /// For native PKCS #11 v3.2 keys, private key bytes never leave the hardware token.
    fn sign(&self, handle: &HsmKeyHandle, message: &[u8]) -> Result<Vec<u8>, HsmError>;

    /// Exports the DER-encoded SubjectPublicKeyInfo (`SPKI`) for the given key handle.
    fn public_key_spki_der(&self, handle: &HsmKeyHandle) -> Result<Vec<u8>, HsmError>;

    /// Verifies token availability and slot login status for `/readyz` probes.
    fn health_check(&self) -> Result<(), HsmError>;
}

/// Factory that initializes the appropriate HSM provider from Twelve-Factor `HsmConfig`.
pub fn build_hsm_provider(cfg: &HsmConfig) -> Result<Arc<dyn HsmProvider>, HsmError> {
    match cfg.mode {
        HsmMode::Pkcs11Native | HsmMode::Pkcs11KekWrapped => {
            let driver = pkcs11_driver::Pkcs11HsmDriver::connect(cfg)?;
            Ok(Arc::new(driver))
        }
        HsmMode::DevSoftwareMock => {
            #[cfg(any(test, feature = "dev-soft-hsm"))]
            {
                let mock = soft_mock::SoftwareHsmFallback::new(&cfg.kek_key_label)?;
                Ok(Arc::new(mock))
            }
            #[cfg(not(any(test, feature = "dev-soft-hsm")))]
            {
                Err(HsmError::ConfigError(
                    "dev-soft-hsm feature is disabled in this production build".into(),
                ))
            }
        }
    }
}

/// Helper re-export so storage layers can pass `Arc<dyn HsmProvider>` directly as `&dyn KekWrapper`.
pub struct HsmKekAdapter(pub Arc<dyn HsmProvider>);

impl std::fmt::Debug for HsmKekAdapter {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("HsmKekAdapter")
            .field("active_kek_id", &self.0.active_kek_id())
            .finish()
    }
}

impl KekWrapper for HsmKekAdapter {
    fn active_kek_id(&self) -> &str {
        self.0.active_kek_id()
    }

    fn wrap_dek(&self, kek_id: &str, dek: &[u8; AES256_KEY_LEN]) -> Result<Vec<u8>, CryptoError> {
        self.0.wrap_dek(kek_id, dek)
    }

    fn unwrap_dek(&self, kek_id: &str, wrapped_dek: &[u8]) -> Result<EphemeralDek, CryptoError> {
        self.0.unwrap_dek(kek_id, wrapped_dek)
    }
}
