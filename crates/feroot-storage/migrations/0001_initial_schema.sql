-- Fe Root (Iron Root) PostgreSQL 16+ Backing Store Schema (TLS 1.3 required in production)
-- Sensitive payloads are AES-256-GCM envelope-encrypted at the application layer with HSM-wrapped DEKs.

CREATE TABLE IF NOT EXISTS issued_certificates (
    serial_hex          TEXT PRIMARY KEY,
    tenant_id           TEXT NOT NULL,
    subject_dn          TEXT NOT NULL,
    profile_name        TEXT NOT NULL,
    not_before          TIMESTAMPTZ NOT NULL,
    not_after           TIMESTAMPTZ NOT NULL,
    revoked_at          TIMESTAMPTZ NULL,
    revocation_reason   TEXT NULL,
    -- JSON-serialized AES-256-GCM EncryptedEnvelope containing DER + metadata
    encrypted_cert_blob JSONB NOT NULL,
    created_at          TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE INDEX IF NOT EXISTS idx_issued_certificates_revoked
    ON issued_certificates (revoked_at)
    WHERE revoked_at IS NOT NULL;

CREATE TABLE IF NOT EXISTS admin_opaque_credentials (
    admin_id            TEXT PRIMARY KEY,
    role                TEXT NOT NULL,
    -- JSON-serialized AES-256-GCM EncryptedEnvelope containing OPAQUE ServerRegistration
    encrypted_record    JSONB NOT NULL,
    created_at          TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    updated_at          TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE TABLE IF NOT EXISTS breakglass_used_nonces (
    nonce_hex           TEXT PRIMARY KEY,
    incident_ticket_id  TEXT NOT NULL,
    operation           TEXT NOT NULL,
    consumed_at         TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

-- Append-only tamper-evident SHA3-256 hash-chained audit trail
CREATE TABLE IF NOT EXISTS audit_log_entries (
    seq                 BIGSERIAL PRIMARY KEY,
    timestamp_utc       TIMESTAMPTZ NOT NULL,
    actor_id            TEXT NOT NULL,
    action              TEXT NOT NULL,
    target_id           TEXT NOT NULL,
    payload_sha3_hex    TEXT NOT NULL,
    prev_hash_hex       TEXT NOT NULL,
    entry_hash_hex      TEXT NOT NULL UNIQUE,
    encrypted_details   JSONB NOT NULL
);
