//! Mandatory Break-Glass Protocol using Threshold Cryptography & Multi-Party Computation.
//!
//! Combines:
//! 1. **FROST $t$-of-$n$ Threshold Signatures (`frost_quorum`)**: Distributed Key Generation
//!    (DKG) and 2-round threshold signing over Ed25519 so the Break-Glass emergency authority
//!    signing key NEVER exists in full on any single machine.
//! 2. **Verifiable Secret Sharing (`vss_recovery`)**: Constant-time GF(256) Shamir Secret
//!    Sharing with SHA3-256 per-share cryptographic commitments for HSM Master Recovery KEK
//!    reconstruction inside a `ZeroizeOnDrop` ephemeral buffer.

pub mod frost_quorum;
pub mod vss_recovery;

use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use thiserror::Error;

#[derive(Debug, Error)]
pub enum BreakGlassError {
    #[error("invalid quorum parameters: threshold t={t}, total n={n}")]
    InvalidQuorumParams { t: u16, n: u16 },
    #[error("insufficient quorum shares: need at least {required}, received {provided}")]
    InsufficientQuorum { required: usize, provided: usize },
    #[error("FROST threshold cryptography error: {0}")]
    FrostError(String),
    #[error("verifiable secret share commitment check failed for custodian {0}")]
    ShareCommitmentMismatch(u8),
    #[error("duplicate custodian share index detected: {0}")]
    DuplicateShareIndex(u8),
    #[error("Break-Glass payload expired or replay detected: {0}")]
    ReplayOrExpired(String),
    #[error("serialization error: {0}")]
    Serialization(String),
}

/// Emergency operations strictly gated behind a t-of-n Break-Glass MPC quorum.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum BreakGlassOperation {
    EmergencyRevokeCa,
    EmergencyFreezeIssuance,
    EmergencyUnfreezeIssuance,
    AuthorizeHsmUnseal,
    ForceCrlPublish,
}

/// Canonical Break-Glass command payload signed by the t-of-n FROST quorum.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct BreakGlassDirective {
    pub operation: BreakGlassOperation,
    pub target_identifier: String,
    pub incident_ticket_id: String,
    pub issued_at: DateTime<Utc>,
    pub expires_at: DateTime<Utc>,
    pub nonce_hex: String,
}

impl BreakGlassDirective {
    /// Produces canonical JSON bytes signed by FROST custodians.
    pub fn canonical_bytes(&self) -> Result<Vec<u8>, BreakGlassError> {
        serde_json::to_vec(self).map_err(|e| BreakGlassError::Serialization(e.to_string()))
    }

    /// Validates temporal window (replay & stale-directive protection).
    pub fn validate_window(&self, max_ttl_secs: i64) -> Result<(), BreakGlassError> {
        let now = Utc::now();
        if now > self.expires_at {
            return Err(BreakGlassError::ReplayOrExpired(
                "Break-Glass directive has expired".into(),
            ));
        }
        let ttl = (self.expires_at - self.issued_at).num_seconds();
        if ttl <= 0 || ttl > max_ttl_secs {
            return Err(BreakGlassError::ReplayOrExpired(format!(
                "directive TTL {ttl}s violates policy bounds (1..={max_ttl_secs}s)"
            )));
        }
        Ok(())
    }
}
