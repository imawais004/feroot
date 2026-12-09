//! Role-Based Access Control (RBAC) & mTLS-thumbprint-bound stateless session tokens.

use crate::ZkAuthError;
use base64::{engine::general_purpose::URL_SAFE_NO_PAD, Engine as _};
use chrono::{Duration, Utc};
use hmac::{Hmac, Mac};
use serde::{Deserialize, Serialize};
use sha2::Sha384;
use subtle::ConstantTimeEq;
use uuid::Uuid;
use zeroize::{Zeroize, ZeroizeOnDrop};

type HmacSha384 = Hmac<Sha384>;

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
pub enum AdminRole {
    Auditor = 1,
    CaOperator = 2,
    BreakGlassCustodian = 3,
    SuperAdmin = 4,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SessionClaims {
    pub jti: String,
    pub sub: String,
    pub role: AdminRole,
    /// RFC 8705 mTLS client certificate SHA-256 thumbprint (`x5t#S256`) if mTLS is active.
    pub mtls_thumbprint: Option<String>,
    pub iat: i64,
    pub exp: i64,
}

/// Stateless HMAC-SHA384 token signer/verifier with automatic memory zeroization.
#[derive(Zeroize, ZeroizeOnDrop)]
pub struct SessionTokenAuthority {
    signing_key: [u8; 48],
}

impl std::fmt::Debug for SessionTokenAuthority {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("SessionTokenAuthority(<REDACTED>)")
    }
}

impl SessionTokenAuthority {
    pub fn from_secret_bytes(key: [u8; 48]) -> Self {
        Self { signing_key: key }
    }

    pub fn generate() -> Self {
        use rand::RngCore;
        let mut key = [0u8; 48];
        rand::rngs::OsRng.fill_bytes(&mut key);
        Self { signing_key: key }
    }

    /// Issues a short-lived signed session token (default 15 minutes).
    pub fn issue_token(
        &self,
        admin_id: &str,
        role: AdminRole,
        mtls_thumbprint: Option<String>,
        ttl_secs: i64,
    ) -> Result<String, ZkAuthError> {
        let now = Utc::now();
        let claims = SessionClaims {
            jti: Uuid::new_v4().to_string(),
            sub: admin_id.to_string(),
            role,
            mtls_thumbprint,
            iat: now.timestamp(),
            exp: (now + Duration::seconds(ttl_secs)).timestamp(),
        };

        let payload_json =
            serde_json::to_vec(&claims).map_err(|e| ZkAuthError::Serialization(e.to_string()))?;
        let payload_b64 = URL_SAFE_NO_PAD.encode(&payload_json);

        let mut mac = HmacSha384::new_from_slice(&self.signing_key)
            .map_err(|e| ZkAuthError::InvalidToken(e.to_string()))?;
        mac.update(payload_b64.as_bytes());
        let tag = mac.finalize().into_bytes();
        let tag_b64 = URL_SAFE_NO_PAD.encode(tag);

        Ok(format!("v1.{payload_b64}.{tag_b64}"))
    }

    /// Verifies token signature in constant time, checks expiration, mTLS thumbprint binding,
    /// and minimum RBAC role.
    pub fn verify_token(
        &self,
        token: &str,
        expected_mtls_thumbprint: Option<&str>,
        min_role: AdminRole,
    ) -> Result<SessionClaims, ZkAuthError> {
        let mut parts = token.split('.');
        let version = parts.next();
        let payload_b64 = parts.next();
        let tag_b64 = parts.next();
        if version != Some("v1") || payload_b64.is_none() || tag_b64.is_none() || parts.next().is_some()
        {
            return Err(ZkAuthError::InvalidToken("malformed token structure".into()));
        }

        let payload_b64 = payload_b64.unwrap_or_default();
        let tag_b64 = tag_b64.unwrap_or_default();
        let provided_tag = URL_SAFE_NO_PAD
            .decode(tag_b64)
            .map_err(|e| ZkAuthError::InvalidToken(format!("invalid tag base64: {e}")))?;

        let mut mac = HmacSha384::new_from_slice(&self.signing_key)
            .map_err(|e| ZkAuthError::InvalidToken(e.to_string()))?;
        mac.update(payload_b64.as_bytes());
        let expected_tag = mac.finalize().into_bytes();

        if provided_tag.len() != expected_tag.len()
            || !bool::from(provided_tag.ct_eq(expected_tag.as_slice()))
        {
            return Err(ZkAuthError::InvalidToken("MAC signature mismatch".into()));
        }

        let payload_bytes = URL_SAFE_NO_PAD
            .decode(payload_b64)
            .map_err(|e| ZkAuthError::InvalidToken(format!("invalid payload base64: {e}")))?;
        let claims: SessionClaims = serde_json::from_slice(&payload_bytes)
            .map_err(|e| ZkAuthError::InvalidToken(format!("invalid claims JSON: {e}")))?;

        if Utc::now().timestamp() > claims.exp {
            return Err(ZkAuthError::InvalidToken("session token expired".into()));
        }

        if let Some(bound_fp) = &claims.mtls_thumbprint {
            if expected_mtls_thumbprint != Some(bound_fp.as_str()) {
                return Err(ZkAuthError::MtlsBindingMismatch);
            }
        }

        if claims.role < min_role {
            return Err(ZkAuthError::Forbidden {
                required: format!("{min_role:?}"),
                actual: format!("{:?}", claims.role),
            });
        }

        Ok(claims)
    }
}
