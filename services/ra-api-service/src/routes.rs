//! Stateless Axum HTTP/TLS 1.3 routes for Registration Authority & OPAQUE Zero-Knowledge Admin Auth.

use axum::{
    extract::{Path, State},
    http::{HeaderMap, StatusCode},
    response::IntoResponse,
    routing::{get, post},
    Json, Router,
};
use base64::{engine::general_purpose::STANDARD, Engine as _};
use chrono::{DateTime, Duration, Utc};
use feroot_config::ServiceConfig;
use feroot_proto::pki::v1::{
    certificate_authority_service_client::CertificateAuthorityServiceClient,
    CertificateProfile as ProtoProfile, RevocationReason, RevokeCertificateRequest,
    SignCertificateRequest, VerifyAuditChainRequest,
};
use feroot_storage::{PkiStore, StoredAdminCredential};
use feroot_zk_auth::{
    opaque::OpaqueAuthServer,
    rbac::{AdminRole, SessionClaims, SessionTokenAuthority},
};
use serde::{Deserialize, Serialize};
use std::collections::HashMap;
use std::sync::Arc;
use tokio::sync::RwLock;
use tonic::transport::Channel;
use tracing::info;
use uuid::Uuid;

struct PendingLogin {
    admin_id: String,
    role: AdminRole,
    server_state: Vec<u8>,
    expires_at: DateTime<Utc>,
}

pub struct RaAppState {
    pub config: ServiceConfig,
    pub store: Arc<dyn PkiStore>,
    pub opaque_server: OpaqueAuthServer,
    pub token_auth: SessionTokenAuthority,
    pub ca_client: RwLock<Option<CertificateAuthorityServiceClient<Channel>>>,
    /// Ephemeral 30-second OPAQUE login states (in multi-replica prod, backed by Redis/Valkey).
    pending_logins: RwLock<HashMap<String, PendingLogin>>,
}

impl std::fmt::Debug for RaAppState {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("RaAppState")
            .field("service_name", &self.config.service_name)
            .finish()
    }
}

impl RaAppState {
    pub fn new(
        config: ServiceConfig,
        store: Arc<dyn PkiStore>,
        opaque_server: OpaqueAuthServer,
        token_auth: SessionTokenAuthority,
        ca_client: Option<CertificateAuthorityServiceClient<Channel>>,
    ) -> Self {
        Self {
            config,
            store,
            opaque_server,
            token_auth,
            ca_client: RwLock::new(ca_client),
            pending_logins: RwLock::new(HashMap::new()),
        }
    }
}

pub fn build_router(state: Arc<RaAppState>) -> Router {
    Router::new()
        .route("/healthz", get(healthz))
        .route("/readyz", get(readyz))
        .route("/v1/auth/register/start", post(register_start))
        .route("/v1/auth/register/finish", post(register_finish))
        .route("/v1/auth/login/start", post(login_start))
        .route("/v1/auth/login/finish", post(login_finish))
        .route("/v1/certificates/issue", post(issue_certificate_handler))
        .route("/v1/certificates/{serial}/revoke", post(revoke_certificate_handler))
        .route("/v1/audit/verify", get(verify_audit_handler))
        .with_state(state)
}

async fn healthz() -> impl IntoResponse {
    (StatusCode::OK, Json(serde_json::json!({ "status": "ok" })))
}

async fn readyz(State(state): State<Arc<RaAppState>>) -> impl IntoResponse {
    match state.store.verify_audit_chain().await {
        Ok(rep) if rep.valid => (
            StatusCode::OK,
            Json(serde_json::json!({
                "status": "ready",
                "audit_entries": rep.entries_verified,
            })),
        ),
        _ => (
            StatusCode::SERVICE_UNAVAILABLE,
            Json(serde_json::json!({ "status": "degraded" })),
        ),
    }
}

#[derive(Deserialize)]
struct RegisterStartReq {
    admin_id: String,
    registration_request_b64: String,
}

#[derive(Serialize)]
struct RegisterStartResp {
    registration_response_b64: String,
}

async fn register_start(
    State(state): State<Arc<RaAppState>>,
    Json(req): Json<RegisterStartReq>,
) -> Result<Json<RegisterStartResp>, (StatusCode, String)> {
    let req_bytes = STANDARD
        .decode(&req.registration_request_b64)
        .map_err(|e| (StatusCode::BAD_REQUEST, format!("invalid base64: {e}")))?;

    let resp_bytes = state
        .opaque_server
        .registration_start(&req.admin_id, &req_bytes)
        .map_err(|e| (StatusCode::BAD_REQUEST, e.to_string()))?;

    Ok(Json(RegisterStartResp {
        registration_response_b64: STANDARD.encode(resp_bytes),
    }))
}

#[derive(Deserialize)]
struct RegisterFinishReq {
    admin_id: String,
    role: AdminRole,
    registration_upload_b64: String,
}

async fn register_finish(
    State(state): State<Arc<RaAppState>>,
    Json(req): Json<RegisterFinishReq>,
) -> Result<(StatusCode, Json<serde_json::Value>), (StatusCode, String)> {
    let upload_bytes = STANDARD
        .decode(&req.registration_upload_b64)
        .map_err(|e| (StatusCode::BAD_REQUEST, format!("invalid base64: {e}")))?;

    let password_file = state
        .opaque_server
        .registration_finish(&upload_bytes)
        .map_err(|e| (StatusCode::BAD_REQUEST, e.to_string()))?;

    state
        .store
        .save_admin_credential(&StoredAdminCredential {
            admin_id: req.admin_id.clone(),
            role: req.role,
            opaque_record_bytes: password_file,
        })
        .await
        .map_err(|e| (StatusCode::INTERNAL_SERVER_ERROR, e.to_string()))?;

    let _ = state
        .store
        .append_audit_event(
            &req.admin_id,
            "ADMIN_OPAQUE_REGISTER",
            &req.admin_id,
            format!(r#"{{"role":"{:?}"}}"#, req.role).as_bytes(),
        )
        .await;

    info!(admin_id = %req.admin_id, role = ?req.role, "Registered admin via OPAQUE + Argon2id");
    Ok((
        StatusCode::CREATED,
        Json(serde_json::json!({ "registered": true, "admin_id": req.admin_id })),
    ))
}

#[derive(Deserialize)]
struct LoginStartReq {
    admin_id: String,
    credential_request_b64: String,
}

#[derive(Serialize)]
struct LoginStartResp {
    login_session_id: String,
    credential_response_b64: String,
}

async fn login_start(
    State(state): State<Arc<RaAppState>>,
    Json(req): Json<LoginStartReq>,
) -> Result<Json<LoginStartResp>, (StatusCode, String)> {
    let cred_req = STANDARD
        .decode(&req.credential_request_b64)
        .map_err(|e| (StatusCode::BAD_REQUEST, format!("invalid base64: {e}")))?;

    let stored = state
        .store
        .get_admin_credential(&req.admin_id)
        .await
        .map_err(|e| (StatusCode::INTERNAL_SERVER_ERROR, e.to_string()))?;

    let role = stored.as_ref().map_or(AdminRole::Auditor, |s| s.role);
    let stored_bytes = stored.as_ref().map(|s| s.opaque_record_bytes.as_slice());

    let (resp_bytes, server_state) = state
        .opaque_server
        .login_start(&req.admin_id, stored_bytes, &cred_req)
        .map_err(|e| (StatusCode::UNAUTHORIZED, e.to_string()))?;

    let login_session_id = Uuid::new_v4().to_string();
    {
        let mut map = state.pending_logins.write().await;
        map.insert(
            login_session_id.clone(),
            PendingLogin {
                admin_id: req.admin_id,
                role,
                server_state,
                expires_at: Utc::now() + Duration::seconds(30),
            },
        );
    }

    Ok(Json(LoginStartResp {
        login_session_id,
        credential_response_b64: STANDARD.encode(resp_bytes),
    }))
}

#[derive(Deserialize)]
struct LoginFinishReq {
    login_session_id: String,
    credential_finalization_b64: String,
}

#[derive(Serialize)]
struct LoginFinishResp {
    access_token: String,
    expires_in_secs: i64,
    role: AdminRole,
}

async fn login_finish(
    State(state): State<Arc<RaAppState>>,
    headers: HeaderMap,
    Json(req): Json<LoginFinishReq>,
) -> Result<Json<LoginFinishResp>, (StatusCode, String)> {
    // Single-use atomic removal prevents replay of CredentialFinalization.
    let pending = {
        let mut map = state.pending_logins.write().await;
        map.remove(&req.login_session_id)
    }
    .ok_or_else(|| (StatusCode::UNAUTHORIZED, "invalid or expired login session".into()))?;

    if Utc::now() > pending.expires_at {
        return Err((StatusCode::UNAUTHORIZED, "OPAQUE login handshake timed out".into()));
    }

    let fin_bytes = STANDARD
        .decode(&req.credential_finalization_b64)
        .map_err(|e| (StatusCode::BAD_REQUEST, format!("invalid base64: {e}")))?;

    let _session_key = state
        .opaque_server
        .login_finish(&pending.server_state, &fin_bytes)
        .map_err(|_| (StatusCode::UNAUTHORIZED, "zero-knowledge authentication failed".into()))?;

    let mtls_fp = headers
        .get("x-client-cert-sha256")
        .and_then(|v| v.to_str().ok())
        .map(ToOwned::to_owned);

    let ttl_secs = 900; // 15-minute short-lived token
    let access_token = state
        .token_auth
        .issue_token(&pending.admin_id, pending.role, mtls_fp, ttl_secs)
        .map_err(|e| (StatusCode::INTERNAL_SERVER_ERROR, e.to_string()))?;

    Ok(Json(LoginFinishResp {
        access_token,
        expires_in_secs: ttl_secs,
        role: pending.role,
    }))
}

fn authorize_request(
    state: &RaAppState,
    headers: &HeaderMap,
    min_role: AdminRole,
) -> Result<SessionClaims, (StatusCode, String)> {
    let auth_header = headers
        .get("authorization")
        .and_then(|v| v.to_str().ok())
        .and_then(|s| s.strip_prefix("Bearer "))
        .ok_or_else(|| (StatusCode::UNAUTHORIZED, "missing Bearer session token".into()))?;

    let mtls_fp = headers
        .get("x-client-cert-sha256")
        .and_then(|v| v.to_str().ok());

    state
        .token_auth
        .verify_token(auth_header, mtls_fp, min_role)
        .map_err(|e| (StatusCode::FORBIDDEN, e.to_string()))
}

#[derive(Deserialize)]
struct IssueCertHttpReq {
    subject_dn: String,
    subject_public_key_der_b64: String,
    alt_public_key_der_b64: Option<String>,
    profile: String,
    validity_days: u32,
    is_ca: bool,
    tenant_id: Option<String>,
}

async fn issue_certificate_handler(
    State(state): State<Arc<RaAppState>>,
    headers: HeaderMap,
    Json(req): Json<IssueCertHttpReq>,
) -> Result<(StatusCode, Json<serde_json::Value>), (StatusCode, String)> {
    let claims = authorize_request(&state, &headers, AdminRole::CaOperator)?;

    let primary_spki = STANDARD
        .decode(&req.subject_public_key_der_b64)
        .map_err(|e| (StatusCode::BAD_REQUEST, format!("invalid primary SPKI base64: {e}")))?;
    let alt_spki = req
        .alt_public_key_der_b64
        .as_deref()
        .map(|s| STANDARD.decode(s))
        .transpose()
        .map_err(|e| (StatusCode::BAD_REQUEST, format!("invalid alt SPKI base64: {e}")))?
        .unwrap_or_default();

    let proto_profile = match req.profile.as_str() {
        "ecc-p256" => ProtoProfile::EccP256,
        "ecc-p384" => ProtoProfile::EccP384,
        "ed25519" => ProtoProfile::Ed25519,
        "mldsa-44" => ProtoProfile::Mldsa44,
        "mldsa-65" => ProtoProfile::Mldsa65,
        "mldsa-87" => ProtoProfile::Mldsa87,
        "slhdsa-sha2-128s" => ProtoProfile::SlhdsaSha2128s,
        "slhdsa-sha2-256s" => ProtoProfile::SlhdsaSha2256s,
        "composite-mldsa44-p256" => ProtoProfile::CompositeMldsa44P256,
        "composite-mldsa65-p384" => ProtoProfile::CompositeMldsa65P384,
        "composite-mldsa87-p384" => ProtoProfile::CompositeMldsa87P384,
        "composite-mldsa87-p521" => ProtoProfile::CompositeMldsa87P521,
        "catalyst-p384-mldsa65" => ProtoProfile::CatalystP384Mldsa65,
        "catalyst-p384-slhdsa256s" => ProtoProfile::CatalystP384Slhdsa256s,
        other => {
            return Err((
                StatusCode::BAD_REQUEST,
                format!("unsupported certificate profile '{other}'"),
            ))
        }
    };

    let mut client = state
        .ca_client
        .read()
        .await
        .clone()
        .ok_or_else(|| (StatusCode::SERVICE_UNAVAILABLE, "ca-signer-service unavailable".into()))?;

    let rpc_resp = client
        .sign_certificate(SignCertificateRequest {
            subject_public_key_der: primary_spki,
            alt_public_key_der: alt_spki,
            subject_dn: req.subject_dn,
            subject_alt_names: vec![],
            profile: proto_profile as i32,
            validity_days: req.validity_days,
            is_ca: req.is_ca,
            requester_id: claims.sub,
            tenant_id: req.tenant_id.unwrap_or_else(|| "default".into()),
        })
        .await
        .map_err(|e| (StatusCode::BAD_GATEWAY, format!("CA gRPC error: {e}")))?
        .into_inner();

    Ok((
        StatusCode::CREATED,
        Json(serde_json::json!({
            "serial_hex": rpc_resp.serial_hex,
            "profile_oid": rpc_resp.profile_oid,
            "certificate_pem": rpc_resp.certificate_pem,
            "not_before_unix": rpc_resp.not_before_unix,
            "not_after_unix": rpc_resp.not_after_unix,
        })),
    ))
}

#[derive(Deserialize)]
struct RevokeHttpReq {
    reason: String,
    justification: String,
}

async fn revoke_certificate_handler(
    State(state): State<Arc<RaAppState>>,
    headers: HeaderMap,
    Path(serial): Path<String>,
    Json(req): Json<RevokeHttpReq>,
) -> Result<Json<serde_json::Value>, (StatusCode, String)> {
    let claims = authorize_request(&state, &headers, AdminRole::CaOperator)?;
    let reason = match req.reason.as_str() {
        "key_compromise" => RevocationReason::KeyCompromise,
        "ca_compromise" => RevocationReason::CaCompromise,
        "superseded" => RevocationReason::Superseded,
        "cessation_of_operation" => RevocationReason::CessationOfOperation,
        _ => RevocationReason::Unspecified,
    };

    let mut client = state
        .ca_client
        .read()
        .await
        .clone()
        .ok_or_else(|| (StatusCode::SERVICE_UNAVAILABLE, "ca-signer-service unavailable".into()))?;

    let resp = client
        .revoke_certificate(RevokeCertificateRequest {
            serial_hex: serial,
            reason: reason as i32,
            actor_id: claims.sub,
            justification: req.justification,
        })
        .await
        .map_err(|e| (StatusCode::BAD_GATEWAY, format!("CA revoke gRPC error: {e}")))?
        .into_inner();

    Ok(Json(serde_json::json!({
        "serial_hex": resp.serial_hex,
        "revoked_at_unix": resp.revoked_at_unix,
        "audit_entry_hash": resp.audit_entry_hash,
    })))
}

async fn verify_audit_handler(
    State(state): State<Arc<RaAppState>>,
    headers: HeaderMap,
) -> Result<Json<serde_json::Value>, (StatusCode, String)> {
    let _claims = authorize_request(&state, &headers, AdminRole::Auditor)?;
    let mut client = state
        .ca_client
        .read()
        .await
        .clone()
        .ok_or_else(|| (StatusCode::SERVICE_UNAVAILABLE, "ca-signer-service unavailable".into()))?;

    let resp = client
        .verify_audit_chain(VerifyAuditChainRequest {})
        .await
        .map_err(|e| (StatusCode::BAD_GATEWAY, e.to_string()))?
        .into_inner();

    Ok(Json(serde_json::json!({
        "valid": resp.valid,
        "entries_verified": resp.entries_verified,
        "head_hash_hex": resp.head_hash_hex,
        "failure_reason": resp.failure_reason,
    })))
}
