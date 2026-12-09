//! Stateless `ra-api-service` entrypoint (Twelve-Factor compliant).

mod routes;

use anyhow::Context;
use feroot_config::ServiceConfig;
use feroot_hsm_pkcs11::{build_hsm_provider, HsmKekAdapter};
use feroot_proto::pki::v1::certificate_authority_service_client::CertificateAuthorityServiceClient;
use feroot_storage::{memory::EncryptedMemoryStore, postgres::PostgresPkiStore, PkiStore};
use feroot_zk_auth::{opaque::OpaqueAuthServer, rbac::SessionTokenAuthority};
use routes::{build_router, RaAppState};
use secrecy::ExposeSecret;
use std::sync::Arc;
use tokio::net::TcpListener;
use tracing::info;

#[tokio::main]
async fn main() -> anyhow::Result<()> {
    tracing_subscriber::fmt()
        .json()
        .with_env_filter(
            tracing_subscriber::EnvFilter::try_from_default_env()
                .unwrap_or_else(|_| tracing_subscriber::EnvFilter::new("info")),
        )
        .init();

    let cfg = ServiceConfig::from_env("ra-api-service", "0.0.0.0:8443")
        .context("failed to load Twelve-Factor config")?;

    let hsm = build_hsm_provider(&cfg.hsm).context("failed to initialize HSM KEK provider")?;
    let kek = Arc::new(HsmKekAdapter(hsm));

    let store: Arc<dyn PkiStore> = if let Some(db_url) = &cfg.database.url {
        let pg = PostgresPkiStore::connect(
            db_url.expose_secret(),
            cfg.database.max_connections,
            kek,
        )
        .await?;
        Arc::new(pg)
    } else {
        Arc::new(EncryptedMemoryStore::new(kek))
    };

    let ca_endpoint = std::env::var("PKI_CA_SIGNER_GRPC_URL")
        .unwrap_or_else(|_| "http://127.0.0.1:9443".into());
    let ca_client = CertificateAuthorityServiceClient::connect(ca_endpoint.clone())
        .await
        .ok();

    let bind_addr = cfg.bind_addr;
    let state = Arc::new(RaAppState::new(
        cfg,
        store,
        OpaqueAuthServer::generate(),
        SessionTokenAuthority::generate(),
        ca_client,
    ));

    let router = build_router(state);
    let listener = TcpListener::bind(bind_addr).await?;
    info!(%bind_addr, %ca_endpoint, "Starting stateless ra-api-service");

    axum::serve(listener, router)
        .with_graceful_shutdown(async {
            let _ = tokio::signal::ctrl_c().await;
            info!("Shutting down ra-api-service gracefully");
        })
        .await?;

    Ok(())
}
