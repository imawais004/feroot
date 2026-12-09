//! Twelve-Factor Factor XII Administrative & Break-Glass MPC Ceremony CLI.
//!
//! Subcommands:
//! - `dkg-init`: Executes trustless t-of-n FROST Distributed Key Generation ceremony.
//! - `quorum-sign`: Runs 2-round FROST threshold signing for an emergency Break-Glass directive.
//! - `vss-split`: Splits an HSM Master Recovery KEK into t-of-n verifiable shares.
//! - `vss-recover`: Verifies custodian shares & reconstructs the HSM Recovery KEK in zeroized RAM.
//! - `admin-register`: Registers a PKI admin via Zero-Knowledge OPAQUE (RFC 9807) + Argon2id.

use anyhow::{bail, Context};
use base64::{engine::general_purpose::STANDARD, Engine as _};
use chrono::{Duration, Utc};
use clap::{Parser, Subcommand};
use feroot_breakglass_mpc::frost_quorum::{
    coordinator_aggregate, coordinator_build_signing_package, custodian_round1_commit,
    custodian_round2_sign, run_trustless_dkg, verify_breakglass_signature, Identifier, KeyPackage,
    PublicKeyPackage,
};
use feroot_breakglass_mpc::vss_recovery::{
    recover_verifiable_secret, split_verifiable_secret, CustodianVssShare, VssVerificationManifest,
};
use feroot_breakglass_mpc::{BreakGlassDirective, BreakGlassOperation};
use feroot_config::Argon2Config;
use feroot_zk_auth::opaque::OpaqueClient;
use feroot_zk_auth::rbac::AdminRole;
use rand::RngCore;
use std::collections::BTreeMap;
use std::fs;
use std::path::PathBuf;
use zeroize::Zeroize;

#[derive(Parser)]
#[command(
    name = "breakglass-mpc-cli",
    version,
    about = "Fe Root (Iron Root) Mandatory Break-Glass Threshold MPC & Zero-Knowledge Admin CLI"
)]
struct Cli {
    #[command(subcommand)]
    command: Commands,
}

#[derive(Subcommand)]
enum Commands {
    /// Run a trustless t-of-n FROST Distributed Key Generation ceremony and export custodian bundles.
    DkgInit {
        #[arg(long, default_value_t = 3)]
        threshold: u16,
        #[arg(long, default_value_t = 5)]
        total: u16,
        #[arg(long)]
        out_dir: PathBuf,
    },
    /// Execute a 2-round FROST threshold signing ceremony across >= t custodian key packages.
    QuorumSign {
        #[arg(long)]
        pubkey_package: PathBuf,
        #[arg(long, required = true)]
        custodian_key: Vec<PathBuf>,
        #[arg(long, default_value_t = 3)]
        threshold: usize,
        #[arg(long)]
        operation: String,
        #[arg(long)]
        target: String,
        #[arg(long)]
        ticket: String,
        #[arg(long)]
        out_file: PathBuf,
    },
    /// Split a 32-byte hex HSM Master Recovery KEK into t-of-n Verifiable Secret Shares.
    VssSplit {
        #[arg(long, default_value_t = 3)]
        threshold: u8,
        #[arg(long, default_value_t = 5)]
        total: u8,
        #[arg(long)]
        out_dir: PathBuf,
    },
    /// Verify >= t custodian VSS shares and reconstruct the HSM Master Recovery KEK fingerprint.
    VssRecover {
        #[arg(long)]
        manifest: PathBuf,
        #[arg(long, required = true)]
        share: Vec<PathBuf>,
    },
    /// Perform Zero-Knowledge OPAQUE (RFC 9807) + Argon2id admin registration against ra-api-service.
    AdminRegister {
        #[arg(long, env = "PKI_RA_API_URL", default_value = "http://127.0.0.1:8443")]
        ra_url: String,
        #[arg(long)]
        admin_id: String,
        #[arg(long, default_value = "CaOperator")]
        role: String,
        #[arg(long, env = "PKI_ADMIN_PASSWORD")]
        password: String,
    },
}

#[tokio::main]
async fn main() -> anyhow::Result<()> {
    let cli = Cli::parse();

    match cli.command {
        Commands::DkgInit {
            threshold,
            total,
            out_dir,
        } => {
            fs::create_dir_all(&out_dir)?;
            let dkg = run_trustless_dkg(threshold, total)?;
            let pub_json = serde_json::to_vec_pretty(&dkg.public_key_package)?;
            fs::write(out_dir.join("frost_public_key_package.json"), &pub_json)?;

            let vk_hex = hex::encode(dkg.public_key_package.verifying_key().serialize()?);
            fs::write(out_dir.join("PKI_BREAKGLASS_FROST_PUBKEY_HEX.txt"), &vk_hex)?;

            for (idx, (_id, pkg)) in dkg.key_packages.iter().enumerate() {
                let bytes = serde_json::to_vec_pretty(pkg)?;
                fs::write(
                    out_dir.join(format!("custodian_{}_key_package.json", idx + 1)),
                    bytes,
                )?;
            }

            println!(
                "FROST {threshold}-of-{total} trustless DKG completed.\nGroup Verifying Key (hex): {vk_hex}\nDistribute each custodian_*_key_package.json to separate hardware-encrypted vaults."
            );
        }

        Commands::QuorumSign {
            pubkey_package,
            custodian_key,
            threshold,
            operation,
            target,
            ticket,
            out_file,
        } => {
            let pub_pkg: PublicKeyPackage =
                serde_json::from_slice(&fs::read(&pubkey_package)?)?;
            let mut loaded_pkgs: Vec<KeyPackage> = Vec::new();
            for path in &custodian_key {
                let kp: KeyPackage = serde_json::from_slice(&fs::read(path)?)?;
                loaded_pkgs.push(kp);
            }

            let op = match operation.as_str() {
                "revoke-ca" => BreakGlassOperation::EmergencyRevokeCa,
                "freeze" => BreakGlassOperation::EmergencyFreezeIssuance,
                "unfreeze" => BreakGlassOperation::EmergencyUnfreezeIssuance,
                "hsm-unseal" => BreakGlassOperation::AuthorizeHsmUnseal,
                "force-crl" => BreakGlassOperation::ForceCrlPublish,
                other => bail!("unknown operation '{other}'"),
            };

            let mut nonce = [0u8; 16];
            rand::rngs::OsRng.fill_bytes(&mut nonce);
            let now = Utc::now();
            let directive = BreakGlassDirective {
                operation: op,
                target_identifier: target,
                incident_ticket_id: ticket,
                issued_at: now,
                expires_at: now + Duration::seconds(240),
                nonce_hex: hex::encode(nonce),
            };
            let canonical_payload = directive.canonical_bytes()?;

            // Round 1: Nonce commitments
            let mut nonces = BTreeMap::new();
            let mut commitments = BTreeMap::new();
            let mut id_map: BTreeMap<Identifier, &KeyPackage> = BTreeMap::new();
            for kp in &loaded_pkgs {
                let id = *kp.identifier();
                let (n, c) = custodian_round1_commit(kp);
                nonces.insert(id, n);
                commitments.insert(id, c);
                id_map.insert(id, kp);
            }

            let signing_pkg =
                coordinator_build_signing_package(commitments, &canonical_payload, threshold)?;

            // Round 2: Partial threshold signature shares
            let mut sig_shares = BTreeMap::new();
            for (id, kp) in &id_map {
                let share = custodian_round2_sign(&signing_pkg, &nonces[id], kp)?;
                sig_shares.insert(*id, share);
            }

            let group_sig = coordinator_aggregate(&signing_pkg, &sig_shares, &pub_pkg, threshold)?;
            let sig_bytes = group_sig.serialize()?;
            let vk_bytes = pub_pkg.verifying_key().serialize()?;
            verify_breakglass_signature(&vk_bytes, &canonical_payload, &sig_bytes)?;

            let artifact = serde_json::json!({
                "directive": directive,
                "canonical_payload_b64": STANDARD.encode(&canonical_payload),
                "frost_group_signature_hex": hex::encode(&sig_bytes),
                "group_verifying_key_hex": hex::encode(&vk_bytes),
                "quorum_size": loaded_pkgs.len(),
            });
            fs::write(&out_file, serde_json::to_vec_pretty(&artifact)?)?;
            println!(
                "Break-Glass quorum directive signed & verified; written to {}",
                out_file.display()
            );
        }

        Commands::VssSplit {
            threshold,
            total,
            out_dir,
        } => {
            fs::create_dir_all(&out_dir)?;
            let mut recovery_kek = [0u8; 32];
            rand::rngs::OsRng.fill_bytes(&mut recovery_kek);

            let (shares, manifest) = split_verifiable_secret(&recovery_kek, threshold, total)?;
            recovery_kek.zeroize();

            fs::write(
                out_dir.join("vss_manifest.json"),
                serde_json::to_vec_pretty(&manifest)?,
            )?;
            for s in &shares {
                fs::write(
                    out_dir.join(format!("vss_custodian_{}.json", s.index)),
                    serde_json::to_vec_pretty(s)?,
                )?;
            }
            println!(
                "Generated {threshold}-of-{total} Verifiable Secret Shares for 256-bit HSM Recovery KEK."
            );
        }

        Commands::VssRecover { manifest, share } => {
            let man: VssVerificationManifest = serde_json::from_slice(&fs::read(&manifest)?)?;
            let mut shares = Vec::with_capacity(share.len());
            for p in &share {
                let s: CustodianVssShare = serde_json::from_slice(&fs::read(p)?)?;
                shares.push(s);
            }
            let recovered = recover_verifiable_secret(&shares, &man)?;
            println!(
                "Verified all {} shares against manifest and reconstructed {}-byte HSM Master KEK in zeroized RAM.",
                shares.len(),
                recovered.0.len()
            );
        }

        Commands::AdminRegister {
            ra_url,
            admin_id,
            role,
            mut password,
        } => {
            let role_enum = match role.as_str() {
                "SuperAdmin" => AdminRole::SuperAdmin,
                "CaOperator" => AdminRole::CaOperator,
                "Auditor" => AdminRole::Auditor,
                "BreakGlassCustodian" => AdminRole::BreakGlassCustodian,
                other => bail!("unknown role '{other}'"),
            };

            let argon2_cfg = Argon2Config {
                memory_kib: 65_536,
                iterations: 3,
                parallelism: 4,
            };

            let (reg_req, client_state) = OpaqueClient::registration_start(password.as_bytes())?;
            let http = reqwest::Client::new();
            let start_resp: serde_json::Value = http
                .post(format!("{ra_url}/v1/auth/register/start"))
                .json(&serde_json::json!({
                    "admin_id": admin_id,
                    "registration_request_b64": STANDARD.encode(reg_req),
                }))
                .send()
                .await
                .context("failed to contact ra-api-service")?
                .error_for_status()?
                .json()
                .await?;

            let resp_b64 = start_resp["registration_response_b64"]
                .as_str()
                .context("missing registration_response_b64")?;
            let resp_bytes = STANDARD.decode(resp_b64)?;

            let upload = OpaqueClient::registration_finish(
                client_state,
                password.as_bytes(),
                &resp_bytes,
                &argon2_cfg,
            )?;
            password.zeroize();

            let finish_resp = http
                .post(format!("{ra_url}/v1/auth/register/finish"))
                .json(&serde_json::json!({
                    "admin_id": admin_id,
                    "role": role_enum,
                    "registration_upload_b64": STANDARD.encode(upload),
                }))
                .send()
                .await?
                .error_for_status()?
                .text()
                .await?;

            println!("Zero-Knowledge OPAQUE + Argon2id registration succeeded: {finish_resp}");
        }
    }

    Ok(())
}
