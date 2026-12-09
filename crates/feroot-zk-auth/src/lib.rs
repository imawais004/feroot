//! Zero-Knowledge Administrative Authentication via OPAQUE (RFC 9807) + Argon2id
//! and mTLS-bound Role-Based Access Control (RBAC).
//!
//! Security guarantee: The PKI control plane NEVER observes an administrator's plaintext
//! password or raw Argon2id digest—neither during registration nor during login.

pub mod opaque;
pub mod rbac;

use thiserror::Error;

#[derive(Debug, Error)]
pub enum ZkAuthError {
    #[error("OPAQUE protocol error: {0}")]
    OpaqueError(String),
    #[error("Argon2id parameter configuration error: {0}")]
    Argon2ConfigError(String),
    #[error("authentication failed")]
    AuthenticationFailed,
    #[error("session token invalid or expired: {0}")]
    InvalidToken(String),
    #[error("insufficient role permissions: required {required}, actual {actual}")]
    Forbidden { required: String, actual: String },
    #[error("mTLS certificate thumbprint mismatch")]
    MtlsBindingMismatch,
    #[error("serialization error: {0}")]
    Serialization(String),
}
