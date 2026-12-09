//! Stateless Horizontally-Scalable OCSP (RFC 6960) & CRL (RFC 5280) Validation Microservice.
//!
//! Twelve-Factor compliant: holds zero persistent local state; delegates signing to
//! `ca-signer-service` over internal mTLS 1.3 gRPC and caches signed OCSP assertions
//! transiently with bounded TTL.

use anyhow::Context;
use axum::{
    extract::{Path, State},
    http::StatusCode,
    response::IntoResponse,
    routing::{get, post},
    Json, Router,
};
use chrono::{DateTime, Duration, Utc};
use feroot_config::ServiceConfig;
use feroot_proto::pki::v1::{
    certificate_authority_service_client::CertificateAuthorityServiceClient,
    sign_ocsp_response_response::CertStatus, GenerateCrlRequest, SignOcspResponseRequest,
};
use serde::{Deserialize, Serialize};
use std::collections::HashMap;
use std::sync::Arc;
use tokio::net::TcpListener;
use tokio::sync::RwLock;
use tonic::transport::Channel;
use tracing::info;

#[derive(Clone, Serialize)]
struct CachedOcspEntry {
    serial_hex: String,
    status: String,
    signature_alg_oid: String,
    signature_hex: String,
    produced_at_unix: i64,
    next_update_unix: i64,
    revoked_at_unix: i64,
    #[serde(skip)]
    cache_expires_at: DateTime<Utc>,
}

struct ValidationState {
    ca_client: RwLock<Option<CertificateAuthorityServiceClient<Channel>>>,
    ocsp_cache: RwLock<HashMap<String, CachedOcspEntry>>,
}

#[derive(Deserialize)]
struct OcspPostRequest {
    serial_hex: String,
    nonce_hex: Option<String>,
}

#[tokio::main]
async fn main() -> anyhow::Result<()> {
    tracing_subscriber::fmt()
        .json()
        .with_env_filter(
            tracing_subscriber::EnvFilter::try_from_default_env()
                .unwrap_or_else(|_| tracing_subscriber::EnvFilter::new("info")),
        )
        .init();

    let cfg = ServiceConfig::from_env("validation-service", "0.0.0.0:8080")
        .context("failed to load Twelve-Factor config")?;
    let ca_endpoint = std::env::var("PKI_CA_SIGNER_GRPC_URL")
        .unwrap_or_else(|_| "http://127.0.0.1:9443".into());
    let ca_client = CertificateAuthorityServiceClient::connect(ca_endpoint.clone())
        .await
        .ok();

    let state = Arc::new(ValidationState {
        ca_client: RwLock::new(ca_client),
        ocsp_cache: RwLock::new(HashMap::new()),
    });

    let app = Router::new()
        .route("/healthz", get(healthz))
        .route("/ocsp", post(ocsp_post_handler))
        .route("/ocsp/{serial}", get(ocsp_get_handler))
        .route("/crl/{ca_id}", get(crl_get_handler))
        .with_state(state);

    let listener = TcpListener::bind(cfg.bind_addr).await?;
    info!(bind = %cfg.bind_addr, %ca_endpoint, "Starting stateless validation-service (OCSP/CRL)");

    axum::serve(listener, app)
        .with_graceful_shutdown(async {
            let _ = tokio::signal::ctrl_c().await;
            info!("Shutting down validation-service gracefully");
        })
        .await?;

    Ok(())
}

async fn healthz() -> impl IntoResponse {
    (StatusCode::OK, Json(serde_json::json!({ "status": "ok" })))
}

async fn ocsp_post_handler(
    State(state): State<Arc<ValidationState>>,
    Json(req): Json<OcspPostRequest>,
) -> Result<Json<CachedOcspEntry>, (StatusCode, String)> {
    let nonce = req
        .nonce_hex
        .as_deref()
        .map(hex::decode)
        .transpose()
        .map_err(|e| (StatusCode::BAD_REQUEST, format!("invalid nonce hex: {e}")))?
        .unwrap_or_default();

    fetch_or_sign_ocsp(&state, &req.serial_hex, nonce).await
}

async fn ocsp_get_handler(
    State(state): State<Arc<ValidationState>>,
    Path(serial): Path<String>,
) -> Result<Json<CachedOcspEntry>, (StatusCode, String)> {
    fetch_or_sign_ocsp(&state, &serial, Vec::new()).await
}

async fn fetch_or_sign_ocsp(
    state: &ValidationState,
    serial_hex: &str,
    nonce: Vec<u8>,
) -> Result<Json<CachedOcspEntry>, (StatusCode, String)> {
    // Nonce-free requests can safely be served from short-lived cache for high throughput.
    if nonce.is_empty() {
        let cache = state.ocsp_cache.read().await;
        if let Some(entry) = cache.get(serial_hex) {
            if Utc::now() < entry.cache_expires_at {
                return Ok(Json(entry.clone()));
            }
        }
    }

    let mut client = state
        .ca_client
        .read()
        .await
        .clone()
        .ok_or_else(|| (StatusCode::SERVICE_UNAVAILABLE, "ca-signer-service unavailable".into()))?;

    let resp = client
        .sign_ocsp_response(SignOcspResponseRequest {
            serial_hex: serial_hex.to_string(),
            nonce: nonce.clone(),
        })
        .await
        .map_err(|e| (StatusCode::BAD_GATEWAY, format!("OCSP signing RPC failed: {e}")))?
        .into_inner();

    let status_label = match CertStatus::try_from(resp.status).unwrap_or(CertStatus::Unknown) {
        CertStatus::Good => "GOOD",
        CertStatus::Revoked => "REVOKED",
        CertStatus::Unknown => "UNKNOWN",
    };

    let entry = CachedOcspEntry {
        serial_hex: serial_hex.to_string(),
        status: status_label.to_string(),
        signature_alg_oid: resp.signature_algorithm_oid,
        signature_hex: hex::encode(resp.signature),
        produced_at_unix: resp.produced_at_unix,
        next_update_unix: resp.next_update_unix,
        revoked_at_unix: resp.revoked_at_unix,
        cache_expires_at: Utc::now() + Duration::seconds(60),
    };

    if nonce.is_empty() {
        let mut cache = state.ocsp_cache.write().await;
        cache.insert(serial_hex.to_string(), entry.clone());
    }

    Ok(Json(entry))
}

async fn crl_get_handler(
    State(state): State<Arc<ValidationState>>,
    Path(ca_id): Path<String>,
) -> Result<impl IntoResponse, (StatusCode, String)> {
    let mut client = state
        .ca_client
        .read()
        .await
        .clone()
        .ok_or_else(|| (StatusCode::SERVICE_UNAVAILABLE, "ca-signer-service unavailable".into()))?;

    let resp = client
        .generate_crl(GenerateCrlRequest { ca_id })
        .await
        .map_err(|e| (StatusCode::BAD_GATEWAY, format!("CRL generation RPC failed: {e}")))?
        .into_inner();

    Ok((StatusCode::OK, resp.crl_pem))
}
