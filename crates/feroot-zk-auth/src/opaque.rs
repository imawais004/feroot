//! OPAQUE (RFC 9807) Augmented PAKE implementation with mandatory Argon2id key stretching.

use crate::ZkAuthError;
use argon2::{Algorithm, Argon2, Params, Version};
use opaque_ke::{
    CipherSuite, ClientLogin, ClientLoginFinishParameters, ClientRegistration,
    ClientRegistrationFinishParameters, CredentialFinalization, CredentialRequest,
    CredentialResponse, Identifiers, RegistrationRequest, RegistrationResponse, RegistrationUpload,
    ServerLogin, ServerLoginParameters, ServerRegistration, ServerSetup,
};
use feroot_config::Argon2Config;
use rand::rngs::OsRng;
use secrecy::{ExposeSecret, SecretBox};
use sha2::Sha512;
use zeroize::{Zeroize, ZeroizeOnDrop};

/// Production OPAQUE CipherSuite:
/// - OPRF: Ristretto255
/// - Authenticated Key Exchange: TripleDH over Ristretto255 + SHA-512
/// - Key Stretching Function (KSF): Argon2id
#[derive(Debug, Clone, Copy)]
pub struct PkiOpaqueSuite;

impl CipherSuite for PkiOpaqueSuite {
    type OprfCs = opaque_ke::Ristretto255;
    type KeyExchange = opaque_ke::TripleDh<opaque_ke::Ristretto255, Sha512>;
    type Ksf = Argon2<'static>;
}

/// Builds a configured Argon2id instance from Twelve-Factor `Argon2Config`.
pub fn build_argon2id(cfg: &Argon2Config) -> Result<Argon2<'static>, ZkAuthError> {
    let params = Params::new(cfg.memory_kib, cfg.iterations, cfg.parallelism, None)
        .map_err(|e| ZkAuthError::Argon2ConfigError(e.to_string()))?;
    Ok(Argon2::new(Algorithm::Argon2id, Version::V0x13, params))
}

/// Ephemeral zeroized session key derived identically by client and server upon login.
#[derive(Zeroize, ZeroizeOnDrop)]
pub struct DerivedSessionKey(pub Vec<u8>);

impl std::fmt::Debug for DerivedSessionKey {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("DerivedSessionKey(<REDACTED>)")
    }
}

/// Server-side OPAQUE authority managing long-term OPRF seed and zero-knowledge exchanges.
pub struct OpaqueAuthServer {
    setup: ServerSetup<PkiOpaqueSuite>,
}

impl std::fmt::Debug for OpaqueAuthServer {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("OpaqueAuthServer")
            .field("setup", &"<REDACTED>")
            .finish()
    }
}

impl OpaqueAuthServer {
    /// Generates a fresh `ServerSetup` (must be persisted AES-256-GCM encrypted in HSM/DB).
    pub fn generate() -> Self {
        let mut rng = OsRng;
        Self {
            setup: ServerSetup::<PkiOpaqueSuite>::new(&mut rng),
        }
    }

    pub fn serialize_setup(&self) -> SecretBox<Vec<u8>> {
        SecretBox::new(Box::new(self.setup.serialize().to_vec()))
    }

    pub fn from_serialized_setup(bytes: &SecretBox<Vec<u8>>) -> Result<Self, ZkAuthError> {
        let setup = ServerSetup::<PkiOpaqueSuite>::deserialize(bytes.expose_secret())
            .map_err(|e| ZkAuthError::OpaqueError(format!("invalid ServerSetup: {e}")))?;
        Ok(Self { setup })
    }

    /// Step 2 of Registration: Server evaluates blinded OPRF request without seeing password.
    pub fn registration_start(
        &self,
        admin_id: &str,
        request_bytes: &[u8],
    ) -> Result<Vec<u8>, ZkAuthError> {
        let req = RegistrationRequest::<PkiOpaqueSuite>::deserialize(request_bytes)
            .map_err(|e| ZkAuthError::OpaqueError(format!("invalid RegistrationRequest: {e}")))?;
        let res = ServerRegistration::<PkiOpaqueSuite>::start(&self.setup, req, admin_id.as_bytes())
            .map_err(|e| ZkAuthError::OpaqueError(format!("ServerRegistration::start failed: {e}")))?;
        Ok(res.message.serialize().to_vec())
    }

    /// Step 4 of Registration: Server stores the opaque password file (encrypted envelope).
    pub fn registration_finish(&self, upload_bytes: &[u8]) -> Result<Vec<u8>, ZkAuthError> {
        let upload = RegistrationUpload::<PkiOpaqueSuite>::deserialize(upload_bytes)
            .map_err(|e| ZkAuthError::OpaqueError(format!("invalid RegistrationUpload: {e}")))?;
        let password_file = ServerRegistration::<PkiOpaqueSuite>::finish(upload);
        Ok(password_file.serialize().to_vec())
    }

    /// Step 2 of Login: Evaluates blinded credential request; returns `(response_bytes, ephemeral_state_bytes)`.
    /// Note: Even if `stored_record` is `None`, OPAQUE performs a dummy evaluation to prevent
    /// user-enumeration timing attacks.
    pub fn login_start(
        &self,
        admin_id: &str,
        stored_record_bytes: Option<&[u8]>,
        credential_request_bytes: &[u8],
    ) -> Result<(Vec<u8>, Vec<u8>), ZkAuthError> {
        let mut rng = OsRng;
        let req = CredentialRequest::<PkiOpaqueSuite>::deserialize(credential_request_bytes)
            .map_err(|e| ZkAuthError::OpaqueError(format!("invalid CredentialRequest: {e}")))?;

        let password_file = stored_record_bytes
            .map(|b| {
                ServerRegistration::<PkiOpaqueSuite>::deserialize(b).map_err(|e| {
                    ZkAuthError::OpaqueError(format!("corrupt stored registration record: {e}"))
                })
            })
            .transpose()?;

        let result = ServerLogin::<PkiOpaqueSuite>::start(
            &mut rng,
            &self.setup,
            password_file,
            req,
            admin_id.as_bytes(),
            ServerLoginParameters::default(),
        )
        .map_err(|e| ZkAuthError::OpaqueError(format!("ServerLogin::start failed: {e}")))?;

        Ok((
            result.message.serialize().to_vec(),
            result.state.serialize().to_vec(),
        ))
    }

    /// Step 4 of Login: Verifies client's zero-knowledge proof (KE3) and derives shared session key.
    pub fn login_finish(
        &self,
        ephemeral_state_bytes: &[u8],
        finalization_bytes: &[u8],
    ) -> Result<DerivedSessionKey, ZkAuthError> {
        let state = ServerLogin::<PkiOpaqueSuite>::deserialize(ephemeral_state_bytes)
            .map_err(|e| ZkAuthError::OpaqueError(format!("invalid ServerLogin state: {e}")))?;
        let finalization = CredentialFinalization::<PkiOpaqueSuite>::deserialize(finalization_bytes)
            .map_err(|e| {
                ZkAuthError::OpaqueError(format!("invalid CredentialFinalization: {e}"))
            })?;

        let result = state
            .finish(finalization, ServerLoginParameters::default())
            .map_err(|_| ZkAuthError::AuthenticationFailed)?;

        Ok(DerivedSessionKey(result.session_key.to_vec()))
    }
}

/// Client-side OPAQUE registration & login helper used by `breakglass-mpc-cli` and Admin CLI.
pub struct OpaqueClient;

impl OpaqueClient {
    pub fn registration_start(
        password: &[u8],
    ) -> Result<(Vec<u8>, ClientRegistration<PkiOpaqueSuite>), ZkAuthError> {
        let mut rng = OsRng;
        let res = ClientRegistration::<PkiOpaqueSuite>::start(&mut rng, password)
            .map_err(|e| ZkAuthError::OpaqueError(e.to_string()))?;
        Ok((res.message.serialize().to_vec(), res.state))
    }

    pub fn registration_finish(
        state: ClientRegistration<PkiOpaqueSuite>,
        password: &[u8],
        response_bytes: &[u8],
        argon2_cfg: &Argon2Config,
    ) -> Result<Vec<u8>, ZkAuthError> {
        let mut rng = OsRng;
        let argon2 = build_argon2id(argon2_cfg)?;
        let resp = RegistrationResponse::<PkiOpaqueSuite>::deserialize(response_bytes)
            .map_err(|e| ZkAuthError::OpaqueError(e.to_string()))?;
        let params = ClientRegistrationFinishParameters::new(Identifiers::default(), Some(&argon2));
        let res = state
            .finish(&mut rng, password, resp, params)
            .map_err(|e| ZkAuthError::OpaqueError(e.to_string()))?;
        Ok(res.message.serialize().to_vec())
    }

    pub fn login_start(
        password: &[u8],
    ) -> Result<(Vec<u8>, ClientLogin<PkiOpaqueSuite>), ZkAuthError> {
        let mut rng = OsRng;
        let res = ClientLogin::<PkiOpaqueSuite>::start(&mut rng, password)
            .map_err(|e| ZkAuthError::OpaqueError(e.to_string()))?;
        Ok((res.message.serialize().to_vec(), res.state))
    }

    pub fn login_finish(
        state: ClientLogin<PkiOpaqueSuite>,
        password: &[u8],
        response_bytes: &[u8],
        argon2_cfg: &Argon2Config,
    ) -> Result<(Vec<u8>, DerivedSessionKey), ZkAuthError> {
        let mut rng = OsRng;
        let argon2 = build_argon2id(argon2_cfg)?;
        let resp = CredentialResponse::<PkiOpaqueSuite>::deserialize(response_bytes)
            .map_err(|e| ZkAuthError::OpaqueError(e.to_string()))?;
        let params = ClientLoginFinishParameters::new(None, Identifiers::default(), Some(&argon2));
        let res = state
            .finish(&mut rng, password, resp, params)
            .map_err(|_| ZkAuthError::AuthenticationFailed)?;
        Ok((
            res.message.serialize().to_vec(),
            DerivedSessionKey(res.session_key.to_vec()),
        ))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn test_argon2_cfg() -> Argon2Config {
        Argon2Config {
            memory_kib: 8192,
            iterations: 2,
            parallelism: 1,
        }
    }

    #[test]
    fn opaque_argon2id_zero_knowledge_registration_and_login() {
        let server = OpaqueAuthServer::generate();
        let cfg = test_argon2_cfg();
        let admin_id = "alice@feroot.internal";
        let password = b"Correct-Horse-Quantum-Battery-Staple-99!";

        // 1. Registration (server never receives password)
        let (reg_req, client_reg_state) = OpaqueClient::registration_start(password).unwrap();
        assert!(!reg_req.windows(password.len()).any(|w| w == password));

        let reg_resp = server.registration_start(admin_id, &reg_req).unwrap();
        let reg_upload =
            OpaqueClient::registration_finish(client_reg_state, password, &reg_resp, &cfg).unwrap();
        let stored_record = server.registration_finish(&reg_upload).unwrap();

        // 2. Successful zero-knowledge login
        let (cred_req, client_login_state) = OpaqueClient::login_start(password).unwrap();
        let (cred_resp, server_state) = server
            .login_start(admin_id, Some(&stored_record), &cred_req)
            .unwrap();
        let (finalization, client_key) =
            OpaqueClient::login_finish(client_login_state, password, &cred_resp, &cfg).unwrap();
        let server_key = server.login_finish(&server_state, &finalization).unwrap();

        assert_eq!(client_key.0, server_key.0);

        // 3. Wrong password MUST fail authentication
        let (bad_req, bad_state) = OpaqueClient::login_start(b"wrong-password").unwrap();
        let (bad_resp, _srv_state) = server
            .login_start(admin_id, Some(&stored_record), &bad_req)
            .unwrap();
        assert!(OpaqueClient::login_finish(bad_state, b"wrong-password", &bad_resp, &cfg).is_err());
    }
}
