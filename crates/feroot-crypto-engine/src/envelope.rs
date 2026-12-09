#![forbid(unsafe_code)]

//! AES-256-GCM Envelope Encryption for Data at Rest.
//!
//! Each database record or secret blob is encrypted with a fresh, random 256-bit DEK
//! wrapped by an HSM-resident Key Encryption Key (KEK), with Additional Authenticated Data (AAD)
//! cryptographically binding `schema_version || table || record_id || tenant_id` to prevent
//! ciphertext swapping or replay across rows.

use crate::error::CryptoError;
use aes_gcm::{
    aead::{Aead, KeyInit, Payload},
    Aes256Gcm, Nonce,
};
use rand::RngCore;
use serde::{Deserialize, Serialize};
use zeroize::{Zeroize, ZeroizeOnDrop};

pub const ENVELOPE_SCHEMA_VERSION: u8 = 1;
pub const AES256_KEY_LEN: usize = 32;
pub const GCM_NONCE_LEN: usize = 12;

/// Ephemeral 256-bit Data Encryption Key automatically zeroized on drop.
#[derive(Zeroize, ZeroizeOnDrop)]
pub struct EphemeralDek([u8; AES256_KEY_LEN]);

impl std::fmt::Debug for EphemeralDek {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("EphemeralDek(<REDACTED>)")
    }
}

impl EphemeralDek {
    pub fn generate() -> Self {
        let mut bytes = [0u8; AES256_KEY_LEN];
        rand::rngs::OsRng.fill_bytes(&mut bytes);
        Self(bytes)
    }

    pub fn from_bytes(bytes: &[u8]) -> Result<Self, CryptoError> {
        if bytes.len() != AES256_KEY_LEN {
            return Err(CryptoError::EnvelopeError(format!(
                "invalid DEK length: expected {AES256_KEY_LEN}, got {}",
                bytes.len()
            )));
        }
        let mut arr = [0u8; AES256_KEY_LEN];
        arr.copy_from_slice(bytes);
        Ok(Self(arr))
    }

    pub fn as_bytes(&self) -> &[u8; AES256_KEY_LEN] {
        &self.0
    }
}

/// Context bound into AES-256-GCM Additional Authenticated Data (AAD).
#[derive(Debug, Clone)]
pub struct EnvelopeContext<'a> {
    pub table_name: &'a str,
    pub record_id: &'a str,
    pub tenant_id: &'a str,
}

impl<'a> EnvelopeContext<'a> {
    pub fn to_aad_bytes(&self) -> Vec<u8> {
        format!(
            "v{ENVELOPE_SCHEMA_VERSION}|{}|{}|{}",
            self.table_name, self.record_id, self.tenant_id
        )
        .into_bytes()
    }
}

/// Self-describing encrypted record persisted in backing storage.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct EncryptedEnvelope {
    pub version: u8,
    pub kek_id: String,
    /// HSM-wrapped 256-bit DEK ciphertext (e.g., `CKM_AES_GCM` wrapped inside PKCS #11 HSM).
    pub wrapped_dek: Vec<u8>,
    /// 96-bit CSPRNG nonce unique per encryption call.
    pub nonce: [u8; GCM_NONCE_LEN],
    /// AES-256-GCM ciphertext concatenated with 128-bit GHASH authentication tag.
    pub ciphertext: Vec<u8>,
}

/// Trait implemented by PKCS #11 HSM drivers to wrap/unwrap DEKs without exposing KEKs.
pub trait KekWrapper: Send + Sync {
    fn active_kek_id(&self) -> &str;
    fn wrap_dek(&self, kek_id: &str, dek: &[u8; AES256_KEY_LEN]) -> Result<Vec<u8>, CryptoError>;
    fn unwrap_dek(&self, kek_id: &str, wrapped_dek: &[u8]) -> Result<EphemeralDek, CryptoError>;
}

/// Encrypts `plaintext` with a fresh DEK using AES-256-GCM and wraps the DEK via `kek_wrapper`.
pub fn seal_envelope(
    kek_wrapper: &dyn KekWrapper,
    ctx: &EnvelopeContext<'_>,
    plaintext: &[u8],
) -> Result<EncryptedEnvelope, CryptoError> {
    let dek = EphemeralDek::generate();
    let cipher = Aes256Gcm::new_from_slice(dek.as_bytes())
        .map_err(|e| CryptoError::EnvelopeError(e.to_string()))?;

    let mut nonce_bytes = [0u8; GCM_NONCE_LEN];
    rand::rngs::OsRng.fill_bytes(&mut nonce_bytes);
    let nonce = Nonce::from_slice(&nonce_bytes);
    let aad = ctx.to_aad_bytes();

    let ciphertext = cipher
        .encrypt(
            nonce,
            Payload {
                msg: plaintext,
                aad: &aad,
            },
        )
        .map_err(|e| CryptoError::EnvelopeError(format!("AES-256-GCM seal failed: {e}")))?;

    let kek_id = kek_wrapper.active_kek_id().to_string();
    let wrapped_dek = kek_wrapper.wrap_dek(&kek_id, dek.as_bytes())?;

    Ok(EncryptedEnvelope {
        version: ENVELOPE_SCHEMA_VERSION,
        kek_id,
        wrapped_dek,
        nonce: nonce_bytes,
        ciphertext,
    })
}

/// Unwraps the DEK via `kek_wrapper` and decrypts/authenticates `envelope` with AES-256-GCM.
pub fn open_envelope(
    kek_wrapper: &dyn KekWrapper,
    ctx: &EnvelopeContext<'_>,
    envelope: &EncryptedEnvelope,
) -> Result<Vec<u8>, CryptoError> {
    if envelope.version != ENVELOPE_SCHEMA_VERSION {
        return Err(CryptoError::EnvelopeError(format!(
            "unsupported envelope version {}",
            envelope.version
        )));
    }

    let dek = kek_wrapper.unwrap_dek(&envelope.kek_id, &envelope.wrapped_dek)?;
    let cipher = Aes256Gcm::new_from_slice(dek.as_bytes())
        .map_err(|e| CryptoError::EnvelopeError(e.to_string()))?;

    let nonce = Nonce::from_slice(&envelope.nonce);
    let aad = ctx.to_aad_bytes();

    cipher
        .decrypt(
            nonce,
            Payload {
                msg: &envelope.ciphertext,
                aad: &aad,
            },
        )
        .map_err(|_| {
            CryptoError::EnvelopeError(
                "AES-256-GCM authentication failed (tampered ciphertext or AAD mismatch)".into(),
            )
        })
}

/// Zero-downtime KEK rotation: unwraps DEK under old KEK and re-wraps under the active KEK
/// without re-encrypting the underlying ciphertext payload.
pub fn rotate_envelope_kek(
    kek_wrapper: &dyn KekWrapper,
    envelope: &EncryptedEnvelope,
) -> Result<EncryptedEnvelope, CryptoError> {
    let dek = kek_wrapper.unwrap_dek(&envelope.kek_id, &envelope.wrapped_dek)?;
    let new_kek_id = kek_wrapper.active_kek_id().to_string();
    let new_wrapped_dek = kek_wrapper.wrap_dek(&new_kek_id, dek.as_bytes())?;

    Ok(EncryptedEnvelope {
        version: envelope.version,
        kek_id: new_kek_id,
        wrapped_dek: new_wrapped_dek,
        nonce: envelope.nonce,
        ciphertext: envelope.ciphertext.clone(),
    })
}
