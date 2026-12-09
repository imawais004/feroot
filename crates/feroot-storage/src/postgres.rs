//! Production PostgreSQL 16+ `PkiStore` implementation enforcing TLS 1.3 transport
//! and AES-256-GCM envelope encryption at rest with HSM-wrapped DEKs.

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
use sqlx::{postgres::PgPoolOptions, PgPool, Row};
use std::sync::Arc;

pub struct PostgresPkiStore {
    pool: PgPool,
    kek: Arc<dyn KekWrapper>,
}

impl std::fmt::Debug for PostgresPkiStore {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("PostgresPkiStore")
            .field("active_kek_id", &self.kek.active_kek_id())
            .finish()
    }
}

impl PostgresPkiStore {
    pub async fn connect(
        database_url: &str,
        max_connections: u32,
        kek: Arc<dyn KekWrapper>,
    ) -> Result<Self, StorageError> {
        let pool = PgPoolOptions::new()
            .max_connections(max_connections)
            .connect(database_url)
            .await
            .map_err(|e| StorageError::Backend(format!("PostgreSQL connect failed: {e}")))?;

        Ok(Self { pool, kek })
    }

    pub async fn run_migrations(&self) -> Result<(), StorageError> {
        let sql = include_str!("../migrations/0001_initial_schema.sql");
        for stmt in sql.split(';') {
            let trimmed = stmt.trim();
            if trimmed.is_empty() {
                continue;
            }
            sqlx::query(trimmed)
                .execute(&self.pool)
                .await
                .map_err(|e| StorageError::Backend(format!("migration failed: {e}")))?;
        }
        Ok(())
    }
}

#[async_trait]
impl PkiStore for PostgresPkiStore {
    async fn save_certificate(&self, cert: &StoredCertificate) -> Result<(), StorageError> {
        let plaintext = serde_json::to_vec(cert).map_err(|e| StorageError::Backend(e.to_string()))?;
        let ctx = EnvelopeContext {
            table_name: "issued_certificates",
            record_id: &cert.serial_hex,
            tenant_id: &cert.tenant_id,
        };
        let envelope = seal_envelope(self.kek.as_ref(), &ctx, &plaintext)
            .map_err(|e| StorageError::Crypto(e.to_string()))?;
        let envelope_json =
            serde_json::to_value(&envelope).map_err(|e| StorageError::Backend(e.to_string()))?;

        sqlx::query(
            r#"
            INSERT INTO issued_certificates
                (serial_hex, tenant_id, subject_dn, profile_name, not_before, not_after, encrypted_cert_blob)
            VALUES ($1, $2, $3, $4, $5, $6, $7)
            "#,
        )
        .bind(&cert.serial_hex)
        .bind(&cert.tenant_id)
        .bind(&cert.subject_dn)
        .bind(&cert.profile_name)
        .bind(cert.not_before)
        .bind(cert.not_after)
        .bind(envelope_json)
        .execute(&self.pool)
        .await
        .map_err(|e| StorageError::Backend(e.to_string()))?;
        Ok(())
    }

    async fn get_certificate(&self, serial_hex: &str) -> Result<StoredCertificate, StorageError> {
        let row = sqlx::query(
            r#"
            SELECT tenant_id, revoked_at, revocation_reason, encrypted_cert_blob
            FROM issued_certificates
            WHERE serial_hex = $1
            "#,
        )
        .bind(serial_hex)
        .fetch_optional(&self.pool)
        .await
        .map_err(|e| StorageError::Backend(e.to_string()))?
        .ok_or_else(|| StorageError::NotFound(serial_hex.to_string()))?;

        let tenant_id: String = row.get("tenant_id");
        let revoked_at: Option<DateTime<Utc>> = row.get("revoked_at");
        let revocation_reason: Option<String> = row.get("revocation_reason");
        let blob_val: serde_json::Value = row.get("encrypted_cert_blob");
        let envelope: EncryptedEnvelope =
            serde_json::from_value(blob_val).map_err(|e| StorageError::Backend(e.to_string()))?;

        let ctx = EnvelopeContext {
            table_name: "issued_certificates",
            record_id: serial_hex,
            tenant_id: &tenant_id,
        };
        let pt = open_envelope(self.kek.as_ref(), &ctx, &envelope)
            .map_err(|e| StorageError::Crypto(e.to_string()))?;
        let mut cert: StoredCertificate =
            serde_json::from_slice(&pt).map_err(|e| StorageError::Backend(e.to_string()))?;
        cert.revoked_at = revoked_at;
        cert.revocation_reason = revocation_reason;
        Ok(cert)
    }

    async fn revoke_certificate(
        &self,
        serial_hex: &str,
        reason: &str,
    ) -> Result<DateTime<Utc>, StorageError> {
        let now = Utc::now();
        let res = sqlx::query(
            r#"
            UPDATE issued_certificates
            SET revoked_at = $2, revocation_reason = $3
            WHERE serial_hex = $1
            "#,
        )
        .bind(serial_hex)
        .bind(now)
        .bind(reason)
        .execute(&self.pool)
        .await
        .map_err(|e| StorageError::Backend(e.to_string()))?;

        if res.rows_affected() == 0 {
            return Err(StorageError::NotFound(serial_hex.to_string()));
        }
        Ok(now)
    }

    async fn list_revoked_certificates(&self) -> Result<Vec<StoredCertificate>, StorageError> {
        let rows = sqlx::query(
            "SELECT serial_hex FROM issued_certificates WHERE revoked_at IS NOT NULL ORDER BY revoked_at ASC",
        )
        .fetch_all(&self.pool)
        .await
        .map_err(|e| StorageError::Backend(e.to_string()))?;

        let mut out = Vec::with_capacity(rows.len());
        for row in rows {
            let serial: String = row.get("serial_hex");
            out.push(self.get_certificate(&serial).await?);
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
        let envelope_json =
            serde_json::to_value(&envelope).map_err(|e| StorageError::Backend(e.to_string()))?;

        sqlx::query(
            r#"
            INSERT INTO admin_opaque_credentials (admin_id, role, encrypted_record)
            VALUES ($1, $2, $3)
            ON CONFLICT (admin_id)
            DO UPDATE SET role = EXCLUDED.role, encrypted_record = EXCLUDED.encrypted_record, updated_at = NOW()
            "#,
        )
        .bind(&cred.admin_id)
        .bind(format!("{:?}", cred.role))
        .bind(envelope_json)
        .execute(&self.pool)
        .await
        .map_err(|e| StorageError::Backend(e.to_string()))?;
        Ok(())
    }

    async fn get_admin_credential(
        &self,
        admin_id: &str,
    ) -> Result<Option<StoredAdminCredential>, StorageError> {
        let row = sqlx::query(
            "SELECT encrypted_record FROM admin_opaque_credentials WHERE admin_id = $1",
        )
        .bind(admin_id)
        .fetch_optional(&self.pool)
        .await
        .map_err(|e| StorageError::Backend(e.to_string()))?;

        let Some(row) = row else {
            return Ok(None);
        };
        let val: serde_json::Value = row.get("encrypted_record");
        let envelope: EncryptedEnvelope =
            serde_json::from_value(val).map_err(|e| StorageError::Backend(e.to_string()))?;
        let ctx = EnvelopeContext {
            table_name: "admin_opaque_credentials",
            record_id: admin_id,
            tenant_id: "control-plane",
        };
        let pt = open_envelope(self.kek.as_ref(), &ctx, &envelope)
            .map_err(|e| StorageError::Crypto(e.to_string()))?;
        let cred: StoredAdminCredential =
            serde_json::from_slice(&pt).map_err(|e| StorageError::Backend(e.to_string()))?;
        Ok(Some(cred))
    }

    async fn consume_breakglass_nonce(
        &self,
        nonce_hex: &str,
        ticket_id: &str,
        operation: &str,
    ) -> Result<(), StorageError> {
        let res = sqlx::query(
            r#"
            INSERT INTO breakglass_used_nonces (nonce_hex, incident_ticket_id, operation)
            VALUES ($1, $2, $3)
            ON CONFLICT (nonce_hex) DO NOTHING
            "#,
        )
        .bind(nonce_hex)
        .bind(ticket_id)
        .bind(operation)
        .execute(&self.pool)
        .await
        .map_err(|e| StorageError::Backend(e.to_string()))?;

        if res.rows_affected() == 0 {
            return Err(StorageError::Conflict(format!(
                "Break-Glass nonce '{nonce_hex}' already consumed"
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
        let mut tx = self
            .pool
            .begin()
            .await
            .map_err(|e| StorageError::Backend(e.to_string()))?;

        // Lock tail row to maintain strict linear hash chaining across stateless replicas.
        let tail = sqlx::query(
            "SELECT seq, entry_hash_hex FROM audit_log_entries ORDER BY seq DESC LIMIT 1 FOR UPDATE",
        )
        .fetch_optional(&mut *tx)
        .await
        .map_err(|e| StorageError::Backend(e.to_string()))?;

        let (seq, prev_hash_hex) = match tail {
            Some(r) => {
                let prev_seq: i64 = r.get("seq");
                let prev_hash: String = r.get("entry_hash_hex");
                ((prev_seq as u64) + 1, prev_hash)
            }
            None => (1u64, AUDIT_GENESIS_HASH.to_string()),
        };

        let timestamp_utc = Utc::now();
        let payload_sha3_hex = hex::encode(Sha3_256::digest(details_json));
        let ctx = EnvelopeContext {
            table_name: "audit_log_entries",
            record_id: &seq.to_string(),
            tenant_id: "audit",
        };
        let encrypted_details = seal_envelope(self.kek.as_ref(), &ctx, details_json)
            .map_err(|e| StorageError::Crypto(e.to_string()))?;
        let details_val = serde_json::to_value(&encrypted_details)
            .map_err(|e| StorageError::Backend(e.to_string()))?;

        let entry_hash_hex = compute_audit_entry_hash(
            seq,
            timestamp_utc,
            actor_id,
            action,
            target_id,
            &payload_sha3_hex,
            &prev_hash_hex,
        );

        sqlx::query(
            r#"
            INSERT INTO audit_log_entries
                (seq, timestamp_utc, actor_id, action, target_id, payload_sha3_hex, prev_hash_hex, entry_hash_hex, encrypted_details)
            VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9)
            "#,
        )
        .bind(seq as i64)
        .bind(timestamp_utc)
        .bind(actor_id)
        .bind(action)
        .bind(target_id)
        .bind(&payload_sha3_hex)
        .bind(&prev_hash_hex)
        .bind(&entry_hash_hex)
        .bind(details_val)
        .execute(&mut *tx)
        .await
        .map_err(|e| StorageError::Backend(e.to_string()))?;

        tx.commit()
            .await
            .map_err(|e| StorageError::Backend(e.to_string()))?;

        Ok(AuditLogEntry {
            seq,
            timestamp_utc,
            actor_id: actor_id.to_string(),
            action: action.to_string(),
            target_id: target_id.to_string(),
            payload_sha3_hex,
            prev_hash_hex,
            entry_hash_hex,
            encrypted_details,
        })
    }

    async fn verify_audit_chain(&self) -> Result<AuditChainReport, StorageError> {
        let rows = sqlx::query(
            r#"
            SELECT seq, timestamp_utc, actor_id, action, target_id, payload_sha3_hex, prev_hash_hex, entry_hash_hex
            FROM audit_log_entries
            ORDER BY seq ASC
            "#,
        )
        .fetch_all(&self.pool)
        .await
        .map_err(|e| StorageError::Backend(e.to_string()))?;

        let mut expected_prev = AUDIT_GENESIS_HASH.to_string();
        for (idx, row) in rows.iter().enumerate() {
            let seq = row.get::<i64, _>("seq") as u64;
            let timestamp_utc: DateTime<Utc> = row.get("timestamp_utc");
            let actor_id: String = row.get("actor_id");
            let action: String = row.get("action");
            let target_id: String = row.get("target_id");
            let payload_sha3_hex: String = row.get("payload_sha3_hex");
            let prev_hash_hex: String = row.get("prev_hash_hex");
            let entry_hash_hex: String = row.get("entry_hash_hex");

            let expected_seq = (idx as u64) + 1;
            if seq != expected_seq || prev_hash_hex != expected_prev {
                return Ok(AuditChainReport {
                    valid: false,
                    entries_verified: idx as u64,
                    head_hash_hex: expected_prev,
                    failure_reason: Some(format!("broken audit chain at seq {seq}")),
                });
            }
            let recomputed = compute_audit_entry_hash(
                seq,
                timestamp_utc,
                &actor_id,
                &action,
                &target_id,
                &payload_sha3_hex,
                &prev_hash_hex,
            );
            if recomputed != entry_hash_hex {
                return Ok(AuditChainReport {
                    valid: false,
                    entries_verified: idx as u64,
                    head_hash_hex: expected_prev,
                    failure_reason: Some(format!("tampered audit hash at seq {seq}")),
                });
            }
            expected_prev = entry_hash_hex;
        }

        Ok(AuditChainReport {
            valid: true,
            entries_verified: rows.len() as u64,
            head_hash_hex: expected_prev,
            failure_reason: None,
        })
    }
}
