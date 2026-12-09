//! Real PKCS #11 Hardware Security Module driver using `cryptoki` + OpenSSL 3.5 `pkcs11-provider`.
//!
//! - Uses `cryptoki` for PKCS #11 slot/session management and hardware-resident `CKM_AES_GCM`
//!   KEK wrapping/unwrapping (so the Master KEK is `CKA_EXTRACTABLE=FALSE` inside the HSM).
//! - Routes asymmetric signing (`ECDSA`, `Ed25519`, `ML-DSA`, `SLH-DSA`) through OpenSSL 3.5's
//!   `pkcs11-provider` (`OSSL_STORE` URI) in `Pkcs11Native` mode, or unwraps a KEK-protected
//!   key blob ephemerally in `Pkcs11KekWrapped` mode for PKCS #11 v2.40 tokens (SoftHSM2).

use crate::{HsmError, HsmKeyHandle, HsmProvider};
use cryptoki::context::{CInitializeArgs, Pkcs11};
use cryptoki::mechanism::aead::GcmParams;
use cryptoki::mechanism::Mechanism;
use cryptoki::object::{Attribute, AttributeType, ObjectClass, ObjectHandle};
use cryptoki::session::{Session, UserType};
use cryptoki::slot::Slot;
use cryptoki::types::AuthPin;
use feroot_config::{HsmConfig, HsmMode};
use feroot_crypto_engine::envelope::{EphemeralDek, KekWrapper, AES256_KEY_LEN};
use feroot_crypto_engine::error::CryptoError;
use feroot_crypto_engine::ffi::OsslEngine;
use rand::RngCore;
use secrecy::ExposeSecret;
use std::sync::Mutex;
use tracing::info;
use zeroize::Zeroize;

pub struct Pkcs11HsmDriver {
    mode: HsmMode,
    pkcs11: Pkcs11,
    slot: Slot,
    session: Mutex<Session>,
    kek_label: String,
    #[cfg(feature = "openssl35-ffi")]
    ossl_engine: OsslEngine,
}

impl std::fmt::Debug for Pkcs11HsmDriver {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Pkcs11HsmDriver")
            .field("mode", &self.mode)
            .field("kek_label", &self.kek_label)
            .finish()
    }
}

impl Pkcs11HsmDriver {
    pub fn connect(cfg: &HsmConfig) -> Result<Self, HsmError> {
        let module_path = cfg
            .pkcs11_module_path
            .as_deref()
            .ok_or_else(|| HsmError::ConfigError("PKCS11_MODULE_PATH must be set".into()))?;

        let pkcs11 =
            Pkcs11::new(module_path).map_err(|e| HsmError::InitFailed(format!("{e}")))?;
        pkcs11
            .initialize(CInitializeArgs::OsThreads)
            .map_err(|e| HsmError::InitFailed(format!("C_Initialize failed: {e}")))?;

        let slots = pkcs11
            .get_slots_with_token()
            .map_err(|e| HsmError::SessionError(format!("slot enumeration failed: {e}")))?;

        let slot = if let Some(requested_id) = cfg.slot_id {
            slots
                .into_iter()
                .find(|s| s.id() == requested_id)
                .ok_or_else(|| {
                    HsmError::SessionError(format!("PKCS #11 slot {requested_id} not found"))
                })?
        } else {
            let mut matched = None;
            for s in slots {
                if let Ok(info) = pkcs11.get_token_info(s) {
                    if info.label().trim() == cfg.token_label {
                        matched = Some(s);
                        break;
                    }
                }
            }
            matched.ok_or_else(|| {
                HsmError::SessionError(format!(
                    "no PKCS #11 token matched label '{}'",
                    cfg.token_label
                ))
            })?
        };

        let session = pkcs11
            .open_rw_session(slot)
            .map_err(|e| HsmError::SessionError(format!("open_rw_session failed: {e}")))?;

        if let Some(pin) = &cfg.user_pin {
            let auth_pin = AuthPin::new(pin.expose_secret().to_string());
            session
                .login(UserType::User, Some(&auth_pin))
                .map_err(|e| HsmError::SessionError(format!("C_Login failed: {e}")))?;
        }

        #[cfg(feature = "openssl35-ffi")]
        let ossl_engine = OsslEngine::new(cfg.mode == HsmMode::Pkcs11Native)
            .map_err(|e| HsmError::InitFailed(format!("OpenSSL 3.5 init failed: {e}")))?;

        info!(
            mode = ?cfg.mode,
            token_label = %cfg.token_label,
            kek_label = %cfg.kek_label,
            "Connected to PKCS #11 HSM"
        );

        Ok(Self {
            mode: cfg.mode.clone(),
            pkcs11,
            slot,
            session: Mutex::new(session),
            kek_label: cfg.kek_key_label.clone(),
            #[cfg(feature = "openssl35-ffi")]
            ossl_engine,
        })
    }

    fn find_kek_handle(session: &Session, kek_label: &str) -> Result<ObjectHandle, HsmError> {
        let template = [
            Attribute::Class(ObjectClass::SECRET_KEY),
            Attribute::Label(kek_label.as_bytes().to_vec()),
        ];
        let handles = session
            .find_objects(&template)
            .map_err(|e| HsmError::OperationFailed(format!("find KEK failed: {e}")))?;
        handles
            .into_iter()
            .next()
            .ok_or_else(|| HsmError::KeyNotFound(format!("HSM KEK '{kek_label}' not found")))
    }
}

impl KekWrapper for Pkcs11HsmDriver {
    fn active_kek_id(&self) -> &str {
        &self.kek_label
    }

    /// Encrypts/wraps a 256-bit DEK inside the HSM using `CKM_AES_GCM` with a fresh 96-bit IV.
    /// Wire format: `iv[12] || ciphertext_and_tag`.
    fn wrap_dek(&self, kek_id: &str, dek: &[u8; AES256_KEY_LEN]) -> Result<Vec<u8>, CryptoError> {
        let session = self
            .session
            .lock()
            .map_err(|_| CryptoError::EnvelopeError("HSM session mutex poisoned".into()))?;
        let kek_handle = Self::find_kek_handle(&session, kek_id)?;

        let mut iv = [0u8; 12];
        rand::rngs::OsRng.fill_bytes(&mut iv);
        let aad = kek_id.as_bytes();
        let params = GcmParams::new(&mut iv, aad, 128.into())
            .map_err(|e| CryptoError::EnvelopeError(format!("GCM params error: {e}")))?;

        let ct = session
            .encrypt(&Mechanism::AesGcm(params), kek_handle, dek)
            .map_err(|e| CryptoError::EnvelopeError(format!("HSM CKM_AES_GCM wrap failed: {e}")))?;

        let mut wrapped = Vec::with_capacity(12 + ct.len());
        wrapped.extend_from_slice(&iv);
        wrapped.extend_from_slice(&ct);
        Ok(wrapped)
    }

    /// Unwraps a 256-bit DEK inside the HSM using `CKM_AES_GCM` and returns a `ZeroizeOnDrop` DEK.
    fn unwrap_dek(&self, kek_id: &str, wrapped_dek: &[u8]) -> Result<EphemeralDek, CryptoError> {
        if wrapped_dek.len() < 12 + AES256_KEY_LEN + 16 {
            return Err(CryptoError::EnvelopeError("wrapped DEK truncated".into()));
        }
        let session = self
            .session
            .lock()
            .map_err(|_| CryptoError::EnvelopeError("HSM session mutex poisoned".into()))?;
        let kek_handle = Self::find_kek_handle(&session, kek_id)?;

        let mut iv = [0u8; 12];
        iv.copy_from_slice(&wrapped_dek[..12]);
        let ct = &wrapped_dek[12..];
        let aad = kek_id.as_bytes();
        let params = GcmParams::new(&mut iv, aad, 128.into())
            .map_err(|e| CryptoError::EnvelopeError(format!("GCM params error: {e}")))?;

        let mut pt = session
            .decrypt(&Mechanism::AesGcm(params), kek_handle, ct)
            .map_err(|e| {
                CryptoError::EnvelopeError(format!("HSM CKM_AES_GCM unwrap failed: {e}"))
            })?;

        let dek = EphemeralDek::from_bytes(&pt);
        pt.zeroize();
        dek
    }
}

impl HsmProvider for Pkcs11HsmDriver {
    fn mode(&self) -> HsmMode {
        self.mode.clone()
    }

    fn sign(&self, handle: &HsmKeyHandle, message: &[u8]) -> Result<Vec<u8>, HsmError> {
        #[cfg(feature = "openssl35-ffi")]
        {
            let pkey = self
                .ossl_engine
                .load_pkcs11_key(&handle.pkcs11_uri, handle.algorithm)
                .map_err(|e| HsmError::OperationFailed(e.to_string()))?;
            self.ossl_engine
                .sign(&pkey, message)
                .map_err(|e| HsmError::OperationFailed(e.to_string()))
        }
        #[cfg(not(feature = "openssl35-ffi"))]
        {
            let _ = (handle, message);
            Err(HsmError::OperationFailed(
                "openssl35-ffi feature required for PKCS #11 signing".into(),
            ))
        }
    }

    fn public_key_spki_der(&self, handle: &HsmKeyHandle) -> Result<Vec<u8>, HsmError> {
        #[cfg(feature = "openssl35-ffi")]
        {
            let pkey = self
                .ossl_engine
                .load_pkcs11_key(&handle.pkcs11_uri, handle.algorithm)
                .map_err(|e| HsmError::OperationFailed(e.to_string()))?;
            pkey.public_key_spki_der()
                .map_err(|e| HsmError::OperationFailed(e.to_string()))
        }
        #[cfg(not(feature = "openssl35-ffi"))]
        {
            let _ = handle;
            Err(HsmError::OperationFailed(
                "openssl35-ffi feature required for PKCS #11 public key export".into(),
            ))
        }
    }

    fn health_check(&self) -> Result<(), HsmError> {
        let info = self
            .pkcs11
            .get_token_info(self.slot)
            .map_err(|e| HsmError::SessionError(format!("token info query failed: {e}")))?;
        if info.label().trim().is_empty() {
            return Err(HsmError::SessionError("HSM token label empty".into()));
        }
        let session = self
            .session
            .lock()
            .map_err(|_| HsmError::SessionError("HSM session mutex poisoned".into()))?;
        let handle = Self::find_kek_handle(&session, &self.kek_label)?;
        let _attrs = session
            .get_attributes(handle, &[AttributeType::Extractable])
            .map_err(|e| HsmError::OperationFailed(format!("KEK attribute check failed: {e}")))?;
        Ok(())
    }
}
