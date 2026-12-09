//! Backing-service storage traits with transparent AES-256-GCM envelope encryption
//! and an immutable SHA3-256 hash-chained audit log.

pub mod memory;
pub mod postgres;

use async_trait::async_trait;
use chrono::{DateTime, Utc};
use feroot_crypto_engine::envelope::EncryptedEnvelope;
use feroot_zk_auth::rbac::AdminRole;
use serde::{Deserialize, Serialize};
use sha3::{Digest, Sha3_256};
use thiserror::Error;

pub const AUDIT_GENESIS_HASH: &str =
    "0000000000000000000000000000000000000000000000000000000000000000";

#[derive(Debug, Error)]
pub enum StorageError {
    #[error("record not found: {0}")]
    NotFound(String),
    #[error("duplicate key or replay detected: {0}")]
    Conflict(String),
    #[error("encryption/decryption error: {0}")]
    Crypto(String),
    #[error("database backend error: {0}")]
    Backend(String),
    #[error("audit chain integrity failure at seq {seq}: {reason}")]
    AuditTampered { seq: u64, reason: String },
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct StoredCertificate {
    pub serial_hex: String,
    pub tenant_id: String,
    pub subject_dn: String,
    pub profile_name: String,
    pub certificate_der: Vec<u8>,
    pub certificate_pem: String,
    pub not_before: DateTime<Utc>,
    pub not_after: DateTime<Utc>,
    pub revoked_at: Option<DateTime<Utc>>,
    pub revocation_reason: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct StoredAdminCredential {
    pub admin_id: String,
    pub role: AdminRole,
    pub opaque_record_bytes: Vec<u8>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AuditLogEntry {
    pub seq: u64,
    pub timestamp_utc: DateTime<Utc>,
    pub actor_id: String,
    pub action: String,
    pub target_id: String,
    pub payload_sha3_hex: String,
    pub prev_hash_hex: String,
    pub entry_hash_hex: String,
    pub encrypted_details: EncryptedEnvelope,
}

#[derive(Debug, Clone)]
pub struct AuditChainReport {
    pub valid: bool,
    pub entries_verified: u64,
    pub head_hash_hex: String,
    pub failure_reason: Option<String>,
}

/// Computes the canonical SHA3-256 link hash for an audit log entry.
pub fn compute_audit_entry_hash(
    seq: u64,
    timestamp_utc: DateTime<Utc>,
    actor_id: &str,
    action: &str,
    target_id: &str,
    payload_sha3_hex: &str,
    prev_hash_hex: &str,
) -> String {
    let mut hasher = Sha3_256::new();
    hasher.update(b"feroot-audit-v1|");
    hasher.update(seq.to_be_bytes());
    hasher.update(timestamp_utc.to_rfc3339().as_bytes());
    hasher.update(b"|");
    hasher.update(actor_id.as_bytes());
    hasher.update(b"|");
    hasher.update(action.as_bytes());
    hasher.update(b"|");
    hasher.update(target_id.as_bytes());
    hasher.update(b"|");
    hasher.update(payload_sha3_hex.as_bytes());
    hasher.update(b"|");
    hasher.update(prev_hash_hex.as_bytes());
    hex::encode(hasher.finalize())
}

#[async_trait]
pub trait PkiStore: Send + Sync {
    async fn save_certificate(&self, cert: &StoredCertificate) -> Result<(), StorageError>;
    async fn get_certificate(&self, serial_hex: &str) -> Result<StoredCertificate, StorageError>;
    async fn revoke_certificate(
        &self,
        serial_hex: &str,
        reason: &str,
    ) -> Result<DateTime<Utc>, StorageError>;
    async fn list_revoked_certificates(&self) -> Result<Vec<StoredCertificate>, StorageError>;

    async fn save_admin_credential(&self, cred: &StoredAdminCredential) -> Result<(), StorageError>;
    async fn get_admin_credential(
        &self,
        admin_id: &str,
    ) -> Result<Option<StoredAdminCredential>, StorageError>;

    /// Atomically records a Break-Glass nonce; returns `Conflict` if already consumed (anti-replay).
    async fn consume_breakglass_nonce(
        &self,
        nonce_hex: &str,
        ticket_id: &str,
        operation: &str,
    ) -> Result<(), StorageError>;

    async fn append_audit_event(
        &self,
        actor_id: &str,
        action: &str,
        target_id: &str,
        details_json: &[u8],
    ) -> Result<AuditLogEntry, StorageError>;

    async fn verify_audit_chain(&self) -> Result<AuditChainReport, StorageError>;
}
