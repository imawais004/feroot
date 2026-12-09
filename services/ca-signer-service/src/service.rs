//! Stateless Tonic gRPC handlers for `CertificateAuthorityService` and `BreakGlassService`.

use chrono::{Duration, Utc};
use feroot_breakglass_mpc::frost_quorum::verify_breakglass_signature;
use feroot_breakglass_mpc::BreakGlassDirective;
use feroot_config::ServiceConfig;
use feroot_crypto_engine::profiles::{AlgorithmSpec, CertificateProfile, KeyUsagePolicy};
use feroot_crypto_engine::x509_builder::{issue_certificate, IssuanceParams};
use feroot_hsm_pkcs11::{HsmKeyHandle, HsmProvider};
use feroot_proto::pki::v1::{
    break_glass_service_server::BreakGlassService,
    certificate_authority_service_server::CertificateAuthorityService,
    sign_ocsp_response_response::CertStatus, BreakGlassActionType,
    CertificateProfile as ProtoProfile, ExecuteBreakGlassActionRequest,
    ExecuteBreakGlassActionResponse, GenerateCrlRequest, GenerateCrlResponse, GetCaChainRequest,
    GetCaChainResponse, RevocationReason, RevokeCertificateRequest, RevokeCertificateResponse,
    SignCertificateRequest, SignCertificateResponse, SignOcspResponseRequest,
    SignOcspResponseResponse, VerifyAuditChainRequest, VerifyAuditChainResponse,
};
use feroot_storage::{PkiStore, StoredCertificate};
use sha3::{Digest, Sha3_256};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::Arc;
use tonic::{Request, Response, Status};
use tracing::{info, warn};

/// Signing key handle registry for the active Intermediate/Issuing CA.
#[derive(Debug, Clone)]
pub struct CaKeyHandles {
    pub issuer_dn: String,
    pub classical_p384: HsmKeyHandle,
    pub pqc_mldsa65: HsmKeyHandle,
    pub pqc_slhdsa256s: HsmKeyHandle,
    pub ca_chain_pem: Vec<String>,
}

pub struct CaSignerApp {
    pub config: ServiceConfig,
    pub hsm: Arc<dyn HsmProvider>,
    pub store: Arc<dyn PkiStore>,
    pub ca_keys: CaKeyHandles,
    pub issuance_frozen: AtomicBool,
    pub crl_counter: AtomicU64,
}

impl std::fmt::Debug for CaSignerApp {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("CaSignerApp")
            .field("issuer_dn", &self.ca_keys.issuer_dn)
            .field("issuance_frozen", &self.issuance_frozen.load(Ordering::SeqCst))
            .finish()
    }
}

impl CaSignerApp {
    fn map_profile(proto: i32) -> Result<CertificateProfile, Status> {
        match ProtoProfile::try_from(proto).unwrap_or(ProtoProfile::Unspecified) {
            ProtoProfile::EccP256 => Ok(CertificateProfile::EccP256),
            ProtoProfile::EccP384 => Ok(CertificateProfile::EccP384),
            ProtoProfile::Ed25519 => Ok(CertificateProfile::Ed25519),
            ProtoProfile::Mldsa44 => Ok(CertificateProfile::MlDsa44),
            ProtoProfile::Mldsa65 => Ok(CertificateProfile::MlDsa65),
            ProtoProfile::Mldsa87 => Ok(CertificateProfile::MlDsa87),
            ProtoProfile::SlhdsaSha2128s => Ok(CertificateProfile::SlhDsaSha2_128s),
            ProtoProfile::SlhdsaSha2256s => Ok(CertificateProfile::SlhDsaSha2_256s),
            ProtoProfile::CompositeMldsa44P256 => Ok(CertificateProfile::CompositeMlDsa44P256),
            ProtoProfile::CompositeMldsa65P384 => Ok(CertificateProfile::CompositeMlDsa65P384),
            ProtoProfile::CompositeMldsa87P384 => Ok(CertificateProfile::CompositeMlDsa87P384),
            ProtoProfile::CompositeMldsa87P521 => Ok(CertificateProfile::CompositeMlDsa87P521),
            ProtoProfile::CatalystP384Mldsa65 => Ok(CertificateProfile::CatalystP384MlDsa65),
            ProtoProfile::CatalystP384Slhdsa256s => Ok(CertificateProfile::CatalystP384SlhDsa256s),
            ProtoProfile::Unspecified => {
                Err(Status::invalid_argument("certificate profile must be specified"))
            }
        }
    }

    fn select_pqc_handle(&self, profile: CertificateProfile) -> &HsmKeyHandle {
        match profile {
            CertificateProfile::SlhDsaSha2_128s
            | CertificateProfile::SlhDsaSha2_256s
            | CertificateProfile::CatalystP384SlhDsa256s => &self.ca_keys.pqc_slhdsa256s,
            CertificateProfile::EccP256
            | CertificateProfile::EccP384
            | CertificateProfile::Ed25519 => &self.ca_keys.classical_p384,
            _ => &self.ca_keys.pqc_mldsa65,
        }
    }
}

#[tonic::async_trait]
impl CertificateAuthorityService for Arc<CaSignerApp> {
    async fn sign_certificate(
        &self,
        request: Request<SignCertificateRequest>,
    ) -> Result<Response<SignCertificateResponse>, Status> {
        if self.issuance_frozen.load(Ordering::SeqCst) {
            return Err(Status::failed_precondition(
                "CA issuance is currently FROZEN via Break-Glass directive",
            ));
        }

        let req = request.into_inner();
        let profile = CaSignerApp::map_profile(req.profile)?;
        let key_usage = if req.is_ca {
            KeyUsagePolicy::ca_signing()
        } else {
            KeyUsagePolicy::leaf_signature()
        };

        let params = IssuanceParams {
            subject_dn: req.subject_dn.clone(),
            issuer_dn: self.ca_keys.issuer_dn.clone(),
            profile,
            validity_days: req.validity_days,
            is_ca: req.is_ca,
            key_usage,
            primary_spki_der: req.subject_public_key_der,
            alt_pqc_spki_der: if req.alt_public_key_der.is_empty() {
                None
            } else {
                Some(req.alt_public_key_der)
            },
        };

        let hsm = Arc::clone(&self.hsm);
        let pqc_handle = self.select_pqc_handle(profile).clone();
        let classical_handle = self.ca_keys.classical_p384.clone();

        let needs_dual = profile.is_composite() || profile.is_catalyst();
        let hsm_primary = Arc::clone(&hsm);
        let hsm_classical = Arc::clone(&hsm);

        let issued = if needs_dual {
            issue_certificate(
                &params,
                move |msg| hsm_primary.sign(&pqc_handle, msg).map_err(Into::into),
                Some(move |msg: &[u8]| hsm_classical.sign(&classical_handle, msg).map_err(Into::into)),
            )
        } else {
            issue_certificate::<_, fn(&[u8]) -> Result<Vec<u8>, _>>(
                &params,
                move |msg| hsm_primary.sign(&pqc_handle, msg).map_err(Into::into),
                None,
            )
        }
        .map_err(|e| Status::invalid_argument(format!("certificate signing failed: {e}")))?;

        let stored = StoredCertificate {
            serial_hex: issued.serial_hex.clone(),
            tenant_id: if req.tenant_id.is_empty() {
                "default".into()
            } else {
                req.tenant_id
            },
            subject_dn: req.subject_dn,
            profile_name: format!("{profile:?}"),
            certificate_der: issued.der.clone(),
            certificate_pem: issued.pem.clone(),
            not_before: issued.not_before,
            not_after: issued.not_after,
            revoked_at: None,
            revocation_reason: None,
        };

        self.store
            .save_certificate(&stored)
            .await
            .map_err(|e| Status::internal(format!("encrypted persistence failed: {e}")))?;

        let audit_payload = serde_json::json!({
            "serial_hex": issued.serial_hex,
            "profile": format!("{profile:?}"),
            "profile_oid": profile.oid().to_string(),
            "is_ca": req.is_ca,
        });
        let _ = self
            .store
            .append_audit_event(
                &req.requester_id,
                "ISSUE_CERTIFICATE",
                &issued.serial_hex,
                audit_payload.to_string().as_bytes(),
            )
            .await
            .map_err(|e| Status::internal(format!("audit log append failed: {e}")))?;

        info!(
            serial = %issued.serial_hex,
            profile = ?profile,
            requester = %req.requester_id,
            "Issued quantum-resistant certificate"
        );

        Ok(Response::new(SignCertificateResponse {
            serial_hex: issued.serial_hex,
            certificate_der: issued.der,
            certificate_pem: issued.pem,
            ca_chain_pem: self.ca_keys.ca_chain_pem.clone(),
            profile_oid: profile.oid().to_string(),
            not_before_unix: issued.not_before.timestamp(),
            not_after_unix: issued.not_after.timestamp(),
        }))
    }

    async fn revoke_certificate(
        &self,
        request: Request<RevokeCertificateRequest>,
    ) -> Result<Response<RevokeCertificateResponse>, Status> {
        let req = request.into_inner();
        let reason_enum =
            RevocationReason::try_from(req.reason).unwrap_or(RevocationReason::Unspecified);
        let reason_str = format!("{reason_enum:?}");

        let revoked_at = self
            .store
            .revoke_certificate(&req.serial_hex, &reason_str)
            .await
            .map_err(|e| Status::not_found(e.to_string()))?;

        let details = serde_json::json!({
            "serial_hex": req.serial_hex,
            "reason": reason_str,
            "justification": req.justification,
        });
        let audit_entry = self
            .store
            .append_audit_event(
                &req.actor_id,
                "REVOKE_CERTIFICATE",
                &req.serial_hex,
                details.to_string().as_bytes(),
            )
            .await
            .map_err(|e| Status::internal(e.to_string()))?;

        Ok(Response::new(RevokeCertificateResponse {
            serial_hex: req.serial_hex,
            revoked_at_unix: revoked_at.timestamp(),
            audit_entry_hash: audit_entry.entry_hash_hex,
        }))
    }

    async fn get_ca_chain(
        &self,
        _request: Request<GetCaChainRequest>,
    ) -> Result<Response<GetCaChainResponse>, Status> {
        Ok(Response::new(GetCaChainResponse {
            ca_chain_pem: self.ca_keys.ca_chain_pem.clone(),
            root_cert_der: Vec::new(),
        }))
    }

    async fn generate_crl(
        &self,
        request: Request<GenerateCrlRequest>,
    ) -> Result<Response<GenerateCrlResponse>, Status> {
        let req = request.into_inner();
        let revoked = self
            .store
            .list_revoked_certificates()
            .await
            .map_err(|e| Status::internal(e.to_string()))?;

        let crl_number = self.crl_counter.fetch_add(1, Ordering::SeqCst) + 1;
        let this_update = Utc::now();
        let next_update = this_update + Duration::hours(24);

        let crl_doc = serde_json::json!({
            "version": "RFC5280-PQC-CRL-v1",
            "ca_id": req.ca_id,
            "issuer_dn": self.ca_keys.issuer_dn,
            "crl_number": crl_number,
            "this_update": this_update.to_rfc3339(),
            "next_update": next_update.to_rfc3339(),
            "revoked": revoked.iter().map(|c| serde_json::json!({
                "serial_hex": c.serial_hex,
                "revoked_at": c.revoked_at,
                "reason": c.revocation_reason,
            })).collect::<Vec<_>>(),
        });
        let crl_bytes = serde_json::to_vec(&crl_doc)
            .map_err(|e| Status::internal(e.to_string()))?;
        let signature = self
            .hsm
            .sign(&self.ca_keys.pqc_mldsa65, &crl_bytes)
            .map_err(|e| Status::internal(format!("CRL HSM signing failed: {e}")))?;

        let signed_bundle = serde_json::json!({
            "tbs_crl_sha3": hex::encode(Sha3_256::digest(&crl_bytes)),
            "signature_alg_oid": AlgorithmSpec::MlDsa65.signature_oid().to_string(),
            "signature_hex": hex::encode(&signature),
            "crl": crl_doc,
        });
        let crl_der = serde_json::to_vec(&signed_bundle)
            .map_err(|e| Status::internal(e.to_string()))?;
        let crl_pem = format!(
            "-----BEGIN PQC X509 CRL-----\n{}\n-----END PQC X509 CRL-----\n",
            hex::encode(&crl_der)
        );

        Ok(Response::new(GenerateCrlResponse {
            crl_der,
            crl_pem,
            crl_number,
            this_update_unix: this_update.timestamp(),
            next_update_unix: next_update.timestamp(),
        }))
    }

    async fn sign_ocsp_response(
        &self,
        request: Request<SignOcspResponseRequest>,
    ) -> Result<Response<SignOcspResponseResponse>, Status> {
        let req = request.into_inner();
        let produced_at = Utc::now();
        let next_update = produced_at + Duration::minutes(15);

        let (status, revoked_at_unix, reason) = match self.store.get_certificate(&req.serial_hex).await {
            Ok(cert) => match cert.revoked_at {
                Some(ts) => (
                    CertStatus::Revoked as i32,
                    ts.timestamp(),
                    RevocationReason::KeyCompromise as i32,
                ),
                None => (CertStatus::Good as i32, 0, RevocationReason::Unspecified as i32),
            },
            Err(_) => (CertStatus::Unknown as i32, 0, RevocationReason::Unspecified as i32),
        };

        let assertion = serde_json::json!({
            "serial_hex": req.serial_hex,
            "status": status,
            "nonce_hex": hex::encode(&req.nonce),
            "produced_at": produced_at.timestamp(),
            "next_update": next_update.timestamp(),
            "revoked_at": revoked_at_unix,
        });
        let assertion_bytes =
            serde_json::to_vec(&assertion).map_err(|e| Status::internal(e.to_string()))?;
        let signature = self
            .hsm
            .sign(&self.ca_keys.pqc_mldsa65, &assertion_bytes)
            .map_err(|e| Status::internal(format!("OCSP HSM signing failed: {e}")))?;

        Ok(Response::new(SignOcspResponseResponse {
            status,
            ocsp_response_der: assertion_bytes,
            signature,
            signature_algorithm_oid: AlgorithmSpec::MlDsa65.signature_oid().to_string(),
            produced_at_unix: produced_at.timestamp(),
            next_update_unix: next_update.timestamp(),
            revoked_at_unix,
            revocation_reason: reason,
        }))
    }

    async fn verify_audit_chain(
        &self,
        _request: Request<VerifyAuditChainRequest>,
    ) -> Result<Response<VerifyAuditChainResponse>, Status> {
        let report = self
            .store
            .verify_audit_chain()
            .await
            .map_err(|e| Status::internal(e.to_string()))?;

        Ok(Response::new(VerifyAuditChainResponse {
            valid: report.valid,
            entries_verified: report.entries_verified,
            head_hash_hex: report.head_hash_hex,
            failure_reason: report.failure_reason.unwrap_or_default(),
        }))
    }
}

#[tonic::async_trait]
impl BreakGlassService for Arc<CaSignerApp> {
    async fn execute_break_glass_action(
        &self,
        request: Request<ExecuteBreakGlassActionRequest>,
    ) -> Result<Response<ExecuteBreakGlassActionResponse>, Status> {
        let req = request.into_inner();

        let vk_hex = self
            .config
            .breakglass
            .frost_group_verifying_key_hex
            .as_deref()
            .ok_or_else(|| {
                Status::failed_precondition(
                    "PKI_BREAKGLASS_FROST_PUBKEY_HEX is not configured on ca-signer-service",
                )
            })?;
        let vk_bytes = hex::decode(vk_hex)
            .map_err(|e| Status::internal(format!("invalid FROST verifying key hex: {e}")))?;

        // 1. Cryptographically verify t-of-n FROST Ed25519 threshold group signature
        verify_breakglass_signature(&vk_bytes, &req.canonical_payload, &req.frost_group_signature)
            .map_err(|e| {
                warn!(error = %e, "Rejected unauthorized Break-Glass attempt");
                Status::permission_denied(format!("FROST threshold verification failed: {e}"))
            })?;

        // 2. Deserialize & validate temporal bounds against replay
        let directive: BreakGlassDirective = serde_json::from_slice(&req.canonical_payload)
            .map_err(|e| Status::invalid_argument(format!("invalid canonical payload: {e}")))?;
        directive
            .validate_window(self.config.breakglass.max_payload_ttl_secs)
            .map_err(|e| Status::failed_precondition(e.to_string()))?;

        // 3. Consume single-use nonce atomically in backing store
        self.store
            .consume_breakglass_nonce(
                &directive.nonce_hex,
                &directive.incident_ticket_id,
                &format!("{:?}", directive.operation),
            )
            .await
            .map_err(|e| Status::already_exists(e.to_string()))?;

        // 4. Execute emergency action
        let action_enum =
            BreakGlassActionType::try_from(req.action_type).unwrap_or(BreakGlassActionType::Unspecified);
        let status_message = match action_enum {
            BreakGlassActionType::EmergencyFreezeIssuance => {
                self.issuance_frozen.store(true, Ordering::SeqCst);
                "CA certificate issuance FROZEN by Break-Glass quorum".to_string()
            }
            BreakGlassActionType::EmergencyUnfreezeIssuance => {
                self.issuance_frozen.store(false, Ordering::SeqCst);
                "CA certificate issuance UNFROZEN by Break-Glass quorum".to_string()
            }
            BreakGlassActionType::EmergencyRevokeCa => {
                self.issuance_frozen.store(true, Ordering::SeqCst);
                let _ = self
                    .store
                    .revoke_certificate(&req.target_identifier, "BREAKGLASS_CA_COMPROMISE")
                    .await;
                format!(
                    "Emergency CA revocation executed for '{}' and issuance frozen",
                    req.target_identifier
                )
            }
            BreakGlassActionType::AuthorizeHsmUnseal => {
                format!(
                    "HSM emergency unseal authorized for incident {}",
                    req.incident_ticket_id
                )
            }
            BreakGlassActionType::ForceCrlPublish => {
                "Emergency CRL republication triggered by Break-Glass quorum".to_string()
            }
            BreakGlassActionType::Unspecified => {
                return Err(Status::invalid_argument("unspecified Break-Glass action"));
            }
        };

        let audit_payload = serde_json::json!({
            "action": format!("{action_enum:?}"),
            "target": req.target_identifier,
            "ticket": req.incident_ticket_id,
            "custodians": req.participating_custodians,
            "nonce_hex": directive.nonce_hex,
        });
        let audit_entry = self
            .store
            .append_audit_event(
                "BREAKGLASS_MPC_QUORUM",
                &format!("{action_enum:?}"),
                &req.target_identifier,
                audit_payload.to_string().as_bytes(),
            )
            .await
            .map_err(|e| Status::internal(e.to_string()))?;

        warn!(
            action = ?action_enum,
            ticket = %req.incident_ticket_id,
            audit_hash = %audit_entry.entry_hash_hex,
            "Executed mandatory Break-Glass quorum action"
        );

        Ok(Response::new(ExecuteBreakGlassActionResponse {
            executed: true,
            status_message,
            audit_entry_hash: audit_entry.entry_hash_hex,
            executed_at_unix: Utc::now().timestamp(),
        }))
    }
}
