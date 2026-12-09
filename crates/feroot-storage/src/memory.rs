//! AES-256-GCM envelope-encrypted in-memory `PkiStore` for deterministic unit & integration tests.

use crate::{
    compute_audit_entry_hash, AuditChainReport, AuditLogEntry, PkiStore, StorageError,
    StoredAdminCredential, StoredCertificate, AUDIT_GENESIS_HASH,
};
use async_trait::async_trait;
use chrono::{DateTime, Utc};
use feroot_crypto_engine::envelope::{
    open_envelope, seal_envelope, EncryptedEnvelope, EnvelopeContext, KekWrapper,
};
use sha3::{Digest, Sha3_256};
use std::collections::{HashMap, HashSet};
use std::sync::Arc;
use tokio::sync::RwLock;

struct EncryptedCertRow {
    tenant_id: String,
    revoked_at: Option<DateTime<Utc>>,
    revocation_reason: Option<String>,
    envelope: EncryptedEnvelope,
}

struct EncryptedAdminRow {
    envelope: EncryptedEnvelope,
}

pub struct EncryptedMemoryStore {
    kek: Arc<dyn KekWrapper>,
    certs: RwLock<HashMap<String, EncryptedCertRow>>,
    admins: RwLock<HashMap<String, EncryptedAdminRow>>,
    used_nonces: RwLock<HashSet<String>>,
    audit_log: RwLock<Vec<AuditLogEntry>>,
}

impl std::fmt::Debug for EncryptedMemoryStore {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("EncryptedMemoryStore")
            .field("active_kek_id", &self.kek.active_kek_id())
            .finish()
    }
}

impl EncryptedMemoryStore {
    pub fn new(kek: Arc<dyn KekWrapper>) -> Self {
        Self {
            kek,
            certs: RwLock::new(HashMap::new()),
            admins: RwLock::new(HashMap::new()),
            used_nonces: RwLock::new(HashSet::new()),
            audit_log: RwLock::new(Vec::new()),
        }
    }
}

#[async_trait]
impl PkiStore for EncryptedMemoryStore {
    async fn save_certificate(&self, cert: &StoredCertificate) -> Result<(), StorageError> {
        let plaintext = serde_json::to_vec(cert).map_err(|e| StorageError::Backend(e.to_string()))?;
        let ctx = EnvelopeContext {
            table_name: "issued_certificates",
            record_id: &cert.serial_hex,
            tenant_id: &cert.tenant_id,
        };
        let envelope = seal_envelope(self.kek.as_ref(), &ctx, &plaintext)
            .map_err(|e| StorageError::Crypto(e.to_string()))?;

        let mut guard = self.certs.write().await;
        guard.insert(
            cert.serial_hex.clone(),
            EncryptedCertRow {
                tenant_id: cert.tenant_id.clone(),
                revoked_at: cert.revoked_at,
                revocation_reason: cert.revocation_reason.clone(),
                envelope,
            },
        );
        Ok(())
    }

    async fn get_certificate(&self, serial_hex: &str) -> Result<StoredCertificate, StorageError> {
        let guard = self.certs.read().await;
        let row = guard
            .get(serial_hex)
            .ok_or_else(|| StorageError::NotFound(serial_hex.to_string()))?;
        let ctx = EnvelopeContext {
            table_name: "issued_certificates",
            record_id: serial_hex,
            tenant_id: &row.tenant_id,
        };
        let pt = open_envelope(self.kek.as_ref(), &ctx, &row.envelope)
            .map_err(|e| StorageError::Crypto(e.to_string()))?;
        let mut cert: StoredCertificate =
            serde_json::from_slice(&pt).map_err(|e| StorageError::Backend(e.to_string()))?;
        cert.revoked_at = row.revoked_at;
        cert.revocation_reason = row.revocation_reason.clone();
        Ok(cert)
    }

    async fn revoke_certificate(
        &self,
        serial_hex: &str,
        reason: &str,
    ) -> Result<DateTime<Utc>, StorageError> {
        let mut guard = self.certs.write().await;
        let row = guard
            .get_mut(serial_hex)
            .ok_or_else(|| StorageError::NotFound(serial_hex.to_string()))?;
        let now = Utc::now();
        row.revoked_at = Some(now);
        row.revocation_reason = Some(reason.to_string());
        Ok(now)
    }

    async fn list_revoked_certificates(&self) -> Result<Vec<StoredCertificate>, StorageError> {
        let serials: Vec<String> = {
            let guard = self.certs.read().await;
            guard
                .iter()
                .filter(|(_, r)| r.revoked_at.is_some())
                .map(|(k, _)| k.clone())
                .collect()
        };
        let mut out = Vec::with_capacity(serials.len());
        for s in serials {
            out.push(self.get_certificate(&s).await?);
        }
        Ok(out)
    }

    async fn save_admin_credential(&self, cred: &StoredAdminCredential) -> Result<(), StorageError> {
        let plaintext = serde_json::to_vec(cred).map_err(|e| StorageError::Backend(e.to_string()))?;
        let ctx = EnvelopeContext {
            table_name: "admin_opaque_credentials",
            record_id: &cred.admin_id,
            tenant_id: "control-plane",
        };
        let envelope = seal_envelope(self.kek.as_ref(), &ctx, &plaintext)
            .map_err(|e| StorageError::Crypto(e.to_string()))?;

        let mut guard = self.admins.write().await;
        guard.insert(cred.admin_id.clone(), EncryptedAdminRow { envelope });
        Ok(())
    }

    async fn get_admin_credential(
        &self,
        admin_id: &str,
    ) -> Result<Option<StoredAdminCredential>, StorageError> {
        let guard = self.admins.read().await;
        let Some(row) = guard.get(admin_id) else {
            return Ok(None);
        };
        let ctx = EnvelopeContext {
            table_name: "admin_opaque_credentials",
            record_id: admin_id,
            tenant_id: "control-plane",
        };
        let pt = open_envelope(self.kek.as_ref(), &ctx, &row.envelope)
            .map_err(|e| StorageError::Crypto(e.to_string()))?;
        let cred: StoredAdminCredential =
            serde_json::from_slice(&pt).map_err(|e| StorageError::Backend(e.to_string()))?;
        Ok(Some(cred))
    }

    async fn consume_breakglass_nonce(
        &self,
        nonce_hex: &str,
        _ticket_id: &str,
        _operation: &str,
    ) -> Result<(), StorageError> {
        let mut guard = self.used_nonces.write().await;
        if !guard.insert(nonce_hex.to_string()) {
            return Err(StorageError::Conflict(format!(
                "Break-Glass nonce '{nonce_hex}' already consumed (replay blocked)"
            )));
        }
        Ok(())
    }

    async fn append_audit_event(
        &self,
        actor_id: &str,
        action: &str,
        target_id: &str,
        details_json: &[u8],
    ) -> Result<AuditLogEntry, StorageError> {
        let mut guard = self.audit_log.write().await;
        let seq = (guard.len() as u64) + 1;
        let prev_hash_hex = guard
            .last()
            .map(|e| e.entry_hash_hex.clone())
            .unwrap_or_else(|| AUDIT_GENESIS_HASH.to_string());
        let timestamp_utc = Utc::now();
        let payload_sha3_hex = hex::encode(Sha3_256::digest(details_json));

        let ctx = EnvelopeContext {
            table_name: "audit_log_entries",
            record_id: &seq.to_string(),
            tenant_id: "audit",
        };
        let encrypted_details = seal_envelope(self.kek.as_ref(), &ctx, details_json)
            .map_err(|e| StorageError::Crypto(e.to_string()))?;

        let entry_hash_hex = compute_audit_entry_hash(
            seq,
            timestamp_utc,
            actor_id,
            action,
            target_id,
            &payload_sha3_hex,
            &prev_hash_hex,
        );

        let entry = AuditLogEntry {
            seq,
            timestamp_utc,
            actor_id: actor_id.to_string(),
            action: action.to_string(),
            target_id: target_id.to_string(),
            payload_sha3_hex,
            prev_hash_hex,
            entry_hash_hex,
            encrypted_details,
        };
        guard.push(entry.clone());
        Ok(entry)
    }

    async fn verify_audit_chain(&self) -> Result<AuditChainReport, StorageError> {
        let guard = self.audit_log.read().await;
        let mut expected_prev = AUDIT_GENESIS_HASH.to_string();

        for (idx, entry) in guard.iter().enumerate() {
            let expected_seq = (idx as u64) + 1;
            if entry.seq != expected_seq || entry.prev_hash_hex != expected_prev {
                return Ok(AuditChainReport {
                    valid: false,
                    entries_verified: idx as u64,
                    head_hash_hex: expected_prev,
                    failure_reason: Some(format!(
                        "broken hash chain link at seq {} (expected prev {})",
                        entry.seq, expected_prev
                    )),
                });
            }
            let recomputed = compute_audit_entry_hash(
                entry.seq,
                entry.timestamp_utc,
                &entry.actor_id,
                &entry.action,
                &entry.target_id,
                &entry.payload_sha3_hex,
                &entry.prev_hash_hex,
            );
            if recomputed != entry.entry_hash_hex {
                return Ok(AuditChainReport {
                    valid: false,
                    entries_verified: idx as u64,
                    head_hash_hex: expected_prev,
                    failure_reason: Some(format!(
                        "entry hash mismatch at seq {} (possible tampering)",
                        entry.seq
                    )),
                });
            }
            expected_prev = entry.entry_hash_hex.clone();
        }

        Ok(AuditChainReport {
            valid: true,
            entries_verified: guard.len() as u64,
            head_hash_hex: expected_prev,
            failure_reason: None,
        })
    }
}
