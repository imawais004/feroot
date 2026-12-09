//! Ephemeral Software HSM Simulator (strictly gated for dev/test environments).
//!
//! Uses OpenSSL 3.5 LTS native key generation (`P-256`, `P-384`, `ML-DSA-65`, `SLH-DSA`)
//! and in-memory AES-256-GCM KEK wrapping (`ZeroizeOnDrop`) to emulate a PKCS #11 v3.2 HSM
//! for local development and automated CI integration tests.

use crate::{HsmError, HsmKeyHandle, HsmProvider};
use aes_gcm::{
    aead::{Aead, KeyInit, Payload},
    Aes256Gcm, Nonce,
};
use feroot_config::HsmMode;
use feroot_crypto_engine::envelope::{EphemeralDek, KekWrapper, AES256_KEY_LEN};
use feroot_crypto_engine::error::CryptoError;
use feroot_crypto_engine::ffi::{EvpPkey, OsslEngine};
use feroot_crypto_engine::profiles::AlgorithmSpec;
use rand::RngCore;
use std::collections::HashMap;
use std::sync::RwLock;
use zeroize::{Zeroize, ZeroizeOnDrop};

#[derive(Zeroize, ZeroizeOnDrop)]
struct MockKek([u8; AES256_KEY_LEN]);

pub struct SoftwareHsmFallback {
    active_kek_id: String,
    keks: RwLock<HashMap<String, MockKek>>,
    engine: OsslEngine,
    keys: RwLock<HashMap<String, EvpPkey>>,
}

impl std::fmt::Debug for SoftwareHsmFallback {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("SoftwareHsmFallback")
            .field("active_kek_id", &self.active_kek_id)
            .finish()
    }
}

impl SoftwareHsmFallback {
    pub fn new(kek_id: &str) -> Result<Self, HsmError> {
        let engine = OsslEngine::new(false)
            .map_err(|e| HsmError::InitFailed(format!("OpenSSL 3.5 engine init failed: {e}")))?;

        let mut kek_bytes = [0u8; AES256_KEY_LEN];
        rand::rngs::OsRng.fill_bytes(&mut kek_bytes);

        let mut keks = HashMap::new();
        keks.insert(kek_id.to_string(), MockKek(kek_bytes));
        kek_bytes.zeroize();

        Ok(Self {
            active_kek_id: kek_id.to_string(),
            keks: RwLock::new(keks),
            engine,
            keys: RwLock::new(HashMap::new()),
        })
    }

    /// Generates and caches a simulated HSM key object inside the mock token.
    pub fn provision_key(
        &self,
        label: &str,
        algorithm: AlgorithmSpec,
    ) -> Result<HsmKeyHandle, HsmError> {
        let key = self
            .engine
            .keygen(algorithm)
            .map_err(|e| HsmError::OperationFailed(e.to_string()))?;

        let mut map = self
            .keys
            .write()
            .map_err(|_| HsmError::OperationFailed("mock key map lock poisoned".into()))?;
        map.insert(label.to_string(), key);

        Ok(HsmKeyHandle {
            label: label.to_string(),
            pkcs11_uri: format!("pkcs11:token=dev-mock;object={label};type=private"),
            algorithm,
        })
    }
}

impl KekWrapper for SoftwareHsmFallback {
    fn active_kek_id(&self) -> &str {
        &self.active_kek_id
    }

    fn wrap_dek(&self, kek_id: &str, dek: &[u8; AES256_KEY_LEN]) -> Result<Vec<u8>, CryptoError> {
        let keks = self
            .keks
            .read()
            .map_err(|_| CryptoError::EnvelopeError("mock KEK lock poisoned".into()))?;
        let kek = keks
            .get(kek_id)
            .ok_or_else(|| CryptoError::EnvelopeError(format!("unknown KEK '{kek_id}'")))?;

        let cipher = Aes256Gcm::new_from_slice(&kek.0)
            .map_err(|e| CryptoError::EnvelopeError(e.to_string()))?;
        let mut iv = [0u8; 12];
        rand::rngs::OsRng.fill_bytes(&mut iv);
        let ct = cipher
            .encrypt(
                Nonce::from_slice(&iv),
                Payload {
                    msg: dek.as_ref(),
                    aad: kek_id.as_bytes(),
                },
            )
            .map_err(|e| CryptoError::EnvelopeError(format!("mock wrap failed: {e}")))?;

        let mut out = Vec::with_capacity(12 + ct.len());
        out.extend_from_slice(&iv);
        out.extend_from_slice(&ct);
        Ok(out)
    }

    fn unwrap_dek(&self, kek_id: &str, wrapped_dek: &[u8]) -> Result<EphemeralDek, CryptoError> {
        if wrapped_dek.len() < 12 + AES256_KEY_LEN + 16 {
            return Err(CryptoError::EnvelopeError("wrapped DEK truncated".into()));
        }
        let keks = self
            .keks
            .read()
            .map_err(|_| CryptoError::EnvelopeError("mock KEK lock poisoned".into()))?;
        let kek = keks
            .get(kek_id)
            .ok_or_else(|| CryptoError::EnvelopeError(format!("unknown KEK '{kek_id}'")))?;

        let (iv, ct) = wrapped_dek.split_at(12);
        let cipher = Aes256Gcm::new_from_slice(&kek.0)
            .map_err(|e| CryptoError::EnvelopeError(e.to_string()))?;
        let mut pt = cipher
            .decrypt(
                Nonce::from_slice(iv),
                Payload {
                    msg: ct,
                    aad: kek_id.as_bytes(),
                },
            )
            .map_err(|_| CryptoError::EnvelopeError("mock unwrap authentication failed".into()))?;
        let dek = EphemeralDek::from_bytes(&pt);
        pt.zeroize();
        dek
    }
}

impl HsmProvider for SoftwareHsmFallback {
    fn mode(&self) -> HsmMode {
        HsmMode::DevSoftwareMock
    }

    fn sign(&self, handle: &HsmKeyHandle, message: &[u8]) -> Result<Vec<u8>, HsmError> {
        let map = self
            .keys
            .read()
            .map_err(|_| HsmError::OperationFailed("mock key map lock poisoned".into()))?;
        let key = map
            .get(&handle.label)
            .ok_or_else(|| HsmError::KeyNotFound(handle.label.clone()))?;
        self.engine
            .sign(key, message)
            .map_err(|e| HsmError::OperationFailed(e.to_string()))
    }

    fn public_key_spki_der(&self, handle: &HsmKeyHandle) -> Result<Vec<u8>, HsmError> {
        let map = self
            .keys
            .read()
            .map_err(|_| HsmError::OperationFailed("mock key map lock poisoned".into()))?;
        let key = map
            .get(&handle.label)
            .ok_or_else(|| HsmError::KeyNotFound(handle.label.clone()))?;
        key.public_key_spki_der()
            .map_err(|e| HsmError::OperationFailed(e.to_string()))
    }

    fn health_check(&self) -> Result<(), HsmError> {
        Ok(())
    }
}
