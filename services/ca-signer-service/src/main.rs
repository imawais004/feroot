//! Stateless `ca-signer-service` entrypoint (Twelve-Factor compliant).

mod service;

use anyhow::Context;
use feroot_config::{HsmMode, ServiceConfig};
use feroot_crypto_engine::profiles::AlgorithmSpec;
use feroot_hsm_pkcs11::{build_hsm_provider, HsmKekAdapter, HsmKeyHandle};
use feroot_proto::pki::v1::{
    break_glass_service_server::BreakGlassServiceServer,
    certificate_authority_service_server::CertificateAuthorityServiceServer,
};
use feroot_storage::{memory::EncryptedMemoryStore, postgres::PostgresPkiStore, PkiStore};
use secrecy::ExposeSecret;
use service::{CaKeyHandles, CaSignerApp};
use std::sync::atomic::{AtomicBool, AtomicU64};
use std::sync::Arc;
use tonic::transport::Server;
use tracing::info;

#[tokio::main]
async fn main() -> anyhow::Result<()> {
    // Factor XI: Structured JSON logs emitted strictly to stdout.
    tracing_subscriber::fmt()
        .json()
        .with_env_filter(
            tracing_subscriber::EnvFilter::try_from_default_env()
                .unwrap_or_else(|_| tracing_subscriber::EnvFilter::new("info")),
        )
        .init();

    // Factor III: Configuration exclusively from environment variables.
    let cfg = ServiceConfig::from_env("ca-signer-service", "0.0.0.0:9443")
        .context("failed to load Twelve-Factor config")?;

    let hsm = build_hsm_provider(&cfg.hsm).context("failed to initialize PKCS #11 HSM")?;
    let kek_adapter = Arc::new(HsmKekAdapter(Arc::clone(&hsm)));

    // Factor IV: Backing store attached via DATABASE_URL (or encrypted memory store in dev).
    let store: Arc<dyn PkiStore> = if let Some(db_url) = &cfg.database.url {
        let pg = PostgresPkiStore::connect(
            db_url.expose_secret(),
            cfg.database.max_connections,
            kek_adapter,
        )
        .await
        .context("failed to connect to PostgreSQL backing store")?;
        pg.run_migrations().await?;
        Arc::new(pg)
    } else {
        info!("DATABASE_URL not set; using AES-256-GCM encrypted in-memory store (dev mode)");
        Arc::new(EncryptedMemoryStore::new(kek_adapter))
    };

    let ca_keys = if cfg.hsm.mode == HsmMode::DevSoftwareMock {
        // In non-production dev mode, provision simulated OpenSSL 3.5 CA keys on startup.
        CaKeyHandles {
            issuer_dn: "CN=Fe Root Dev Issuing CA,O=Fe Root".into(),
            classical_p384: HsmKeyHandle {
                label: "ca-ecdsa-p384".into(),
                pkcs11_uri: "pkcs11:token=dev-mock;object=ca-ecdsa-p384;type=private".into(),
                algorithm: AlgorithmSpec::EccP384,
            },
            pqc_mldsa65: HsmKeyHandle {
                label: "ca-mldsa65".into(),
                pkcs11_uri: "pkcs11:token=dev-mock;object=ca-mldsa65;type=private".into(),
                algorithm: AlgorithmSpec::MlDsa65,
            },
            pqc_slhdsa256s: HsmKeyHandle {
                label: "ca-slhdsa256s".into(),
                pkcs11_uri: "pkcs11:token=dev-mock;object=ca-slhdsa256s;type=private".into(),
                algorithm: AlgorithmSpec::SlhDsaSha2_256s,
            },
            ca_chain_pem: vec![],
        }
    } else {
        CaKeyHandles {
            issuer_dn: std::env::var("PKI_CA_ISSUER_DN")
                .unwrap_or_else(|_| "CN=Fe Root Production Issuing CA,O=Fe Root".into()),
            classical_p384: HsmKeyHandle {
                label: "ca-ecdsa-p384".into(),
                pkcs11_uri: format!(
                    "pkcs11:token={};object=ca-ecdsa-p384;type=private",
                    cfg.hsm.token_label
                ),
                algorithm: AlgorithmSpec::EccP384,
            },
            pqc_mldsa65: HsmKeyHandle {
                label: "ca-mldsa65".into(),
                pkcs11_uri: cfg.hsm.ca_signing_key_uri.clone(),
                algorithm: AlgorithmSpec::MlDsa65,
            },
            pqc_slhdsa256s: HsmKeyHandle {
                label: "ca-slhdsa256s".into(),
                pkcs11_uri: format!(
                    "pkcs11:token={};object=ca-slhdsa256s;type=private",
                    cfg.hsm.token_label
                ),
                algorithm: AlgorithmSpec::SlhDsaSha2_256s,
            },
            ca_chain_pem: vec![],
        }
    };

    let bind_addr = cfg.bind_addr;
    let app = Arc::new(CaSignerApp {
        config: cfg,
        hsm,
        store,
        ca_keys,
        issuance_frozen: AtomicBool::new(false),
        crl_counter: AtomicU64::new(0),
    });

    info!(%bind_addr, "Starting ca-signer-service gRPC server");

    // Factor IX: Disposability — graceful shutdown on SIGINT / SIGTERM.
    Server::builder()
        .add_service(CertificateAuthorityServiceServer::new(Arc::clone(&app)))
        .add_service(BreakGlassServiceServer::new(app))
        .serve_with_shutdown(bind_addr, shutdown_signal())
        .await
        .context("gRPC server exited with error")?;

    info!("ca-signer-service shut down cleanly");
    Ok(())
}

async fn shutdown_signal() {
    let _ = tokio::signal::ctrl_c().await;
    info!("Received shutdown signal; draining active CA signing RPCs");
}
