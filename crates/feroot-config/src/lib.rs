//! Twelve-Factor App (Factor III) strict environment-variable configuration loader.
//!
//! All runtime configuration is sourced exclusively from environment variables,
//! validated fail-fast on startup, and wraps sensitive credentials in `secrecy::SecretString`.

use secrecy::SecretString;
use std::env;
use std::net::SocketAddr;
use thiserror::Error;

/// Minimum OWASP/RFC 9106 Argon2id memory cost in KiB (64 MiB).
pub const MIN_ARGON2_MEMORY_KIB: u32 = 65_536;
/// Minimum Argon2id time cost (iterations).
pub const MIN_ARGON2_ITERATIONS: u32 = 3;
/// Minimum Argon2id parallelism lanes.
pub const MIN_ARGON2_PARALLELISM: u32 = 1;

#[derive(Debug, Error)]
pub enum ConfigError {
    #[error("missing required environment variable: {0}")]
    MissingVar(String),
    #[error("invalid value for environment variable {key}: {reason}")]
    InvalidVar { key: String, reason: String },
    #[error("security policy violation for {key}: {reason}")]
    InsecureConfig { key: String, reason: String },
}

#[derive(Debug, Clone)]
pub struct ServiceConfig {
    pub service_name: String,
    pub bind_addr: SocketAddr,
    pub environment: String,
    pub log_level: String,
    pub shutdown_grace_secs: u64,
    pub tls: TlsConfig,
    pub hsm: HsmConfig,
    pub database: DatabaseConfig,
    pub redis_url: Option<SecretString>,
    pub argon2: Argon2Config,
    pub breakglass: BreakGlassConfig,
}

#[derive(Debug, Clone)]
pub struct TlsConfig {
    /// Enforces TLS 1.3 only (no TLS 1.2 fallback allowed in production).
    pub enforce_tls13_only: bool,
    /// OpenSSL 3.5 hybrid post-quantum key exchange groups list.
    pub pq_groups: String,
    /// TLS 1.3 AEAD cipher suites.
    pub ciphersuites: String,
    pub cert_path: Option<String>,
    pub key_path: Option<String>,
    pub ca_bundle_path: Option<String>,
    pub require_client_mtls: bool,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum HsmMode {
    /// Native PKCS #11 v3.2 / OpenSSL 3.5 pkcs11-provider direct hardware signing.
    Pkcs11Native,
    /// PKCS #11 v2.40 HSM KEK-wrapped envelope mode (SoftHSM2 / legacy hardware HSMs).
    Pkcs11KekWrapped,
    /// Software mock HSM (strictly forbidden in `production` environment).
    DevSoftwareMock,
}

#[derive(Debug, Clone)]
pub struct HsmConfig {
    pub mode: HsmMode,
    pub pkcs11_module_path: Option<String>,
    pub pkcs11_provider_path: Option<String>,
    pub token_label: String,
    pub slot_id: Option<u64>,
    pub user_pin: Option<SecretString>,
    pub kek_key_label: String,
    pub ca_signing_key_uri: String,
}

#[derive(Debug, Clone)]
pub struct DatabaseConfig {
    pub url: Option<SecretString>,
    pub max_connections: u32,
    pub require_tls: bool,
    pub active_kek_id: String,
}

#[derive(Debug, Clone)]
pub struct Argon2Config {
    pub memory_kib: u32,
    pub iterations: u32,
    pub parallelism: u32,
}

#[derive(Debug, Clone)]
pub struct BreakGlassConfig {
    pub threshold_t: u16,
    pub total_custodians_n: u16,
    /// Hex-encoded 32-byte FROST Ed25519 group verifying key.
    pub frost_group_verifying_key_hex: Option<String>,
    /// Maximum age (seconds) of a signed Break-Glass payload to prevent replay.
    pub max_payload_ttl_secs: i64,
}

impl ServiceConfig {
    /// Loads and strictly validates all configuration from environment variables.
    pub fn from_env(default_service_name: &str, default_bind: &str) -> Result<Self, ConfigError> {
        let service_name = env_or("PKI_SERVICE_NAME", default_service_name);
        let environment = env_or("PKI_ENV", "development");
        let log_level = env_or("RUST_LOG", "info");

        let bind_raw = env_or("PKI_BIND_ADDR", default_bind);
        let bind_addr: SocketAddr = bind_raw.parse().map_err(|e| ConfigError::InvalidVar {
            key: "PKI_BIND_ADDR".into(),
            reason: format!("{e}"),
        })?;

        let shutdown_grace_secs = parse_u64_or("PKI_SHUTDOWN_GRACE_SECS", 30)?;

        let enforce_tls13_only = parse_bool_or("PKI_TLS_ENFORCE_13_ONLY", true)?;
        if !enforce_tls13_only {
            return Err(ConfigError::InsecureConfig {
                key: "PKI_TLS_ENFORCE_13_ONLY".into(),
                reason: "TLS 1.3 is mandatory; disabling TLS 1.3 enforcement is prohibited".into(),
            });
        }

        let pq_groups = env_or(
            "PKI_TLS_GROUPS",
            "X25519MLKEM768:SecP384r1MLKEM1024:X25519",
        );
        let ciphersuites = env_or(
            "PKI_TLS_CIPHERSUITES",
            "TLS_AES_256_GCM_SHA384:TLS_CHACHA20_POLY1305_SHA256",
        );

        let tls = TlsConfig {
            enforce_tls13_only,
            pq_groups,
            ciphersuites,
            cert_path: env::var("PKI_TLS_CERT_PATH").ok(),
            key_path: env::var("PKI_TLS_KEY_PATH").ok(),
            ca_bundle_path: env::var("PKI_TLS_CA_BUNDLE_PATH").ok(),
            require_client_mtls: parse_bool_or("PKI_TLS_REQUIRE_MTLS", environment == "production")?,
        };

        let hsm_mode_raw = env_or("PKI_HSM_MODE", "dev-software-mock");
        let mode = match hsm_mode_raw.as_str() {
            "pkcs11-native" => HsmMode::Pkcs11Native,
            "pkcs11-kek-wrapped" => HsmMode::Pkcs11KekWrapped,
            "dev-software-mock" => {
                if environment == "production" {
                    return Err(ConfigError::InsecureConfig {
                        key: "PKI_HSM_MODE".into(),
                        reason: "dev-software-mock HSM is strictly forbidden when PKI_ENV=production".into(),
                    });
                }
                HsmMode::DevSoftwareMock
            }
            other => {
                return Err(ConfigError::InvalidVar {
                    key: "PKI_HSM_MODE".into(),
                    reason: format!("unsupported HSM mode '{other}'"),
                });
            }
        };

        let hsm = HsmConfig {
            mode: mode.clone(),
            pkcs11_module_path: env::var("PKCS11_MODULE_PATH").ok(),
            pkcs11_provider_path: env::var("OPENSSL_PKCS11_PROVIDER_PATH").ok(),
            token_label: env_or("PKCS11_TOKEN_LABEL", "feroot-token"),
            slot_id: env::var("PKCS11_SLOT_ID")
                .ok()
                .map(|v| {
                    v.parse::<u64>().map_err(|e| ConfigError::InvalidVar {
                        key: "PKCS11_SLOT_ID".into(),
                        reason: format!("{e}"),
                    })
                })
                .transpose()?,
            user_pin: env::var("PKCS11_USER_PIN").ok().map(SecretString::from),
            kek_key_label: env_or("PKI_HSM_KEK_LABEL", "feroot-master-kek-v1"),
            ca_signing_key_uri: env_or(
                "PKI_CA_SIGNING_KEY_URI",
                "pkcs11:token=feroot-token;object=ca-mldsa65;type=private",
            ),
        };

        if matches!(mode, HsmMode::Pkcs11Native | HsmMode::Pkcs11KekWrapped)
            && hsm.pkcs11_module_path.is_none()
        {
            return Err(ConfigError::MissingVar("PKCS11_MODULE_PATH".into()));
        }

        let database = DatabaseConfig {
            url: env::var("DATABASE_URL").ok().map(SecretString::from),
            max_connections: parse_u32_or("PKI_DB_MAX_CONNECTIONS", 20)?,
            require_tls: parse_bool_or("PKI_DB_REQUIRE_TLS", environment == "production")?,
            active_kek_id: env_or("PKI_ACTIVE_KEK_ID", "kek-v1"),
        };

        let memory_kib = parse_u32_or("PKI_ARGON2_MEMORY_KIB", MIN_ARGON2_MEMORY_KIB)?;
        let iterations = parse_u32_or("PKI_ARGON2_ITERATIONS", MIN_ARGON2_ITERATIONS)?;
        let parallelism = parse_u32_or("PKI_ARGON2_PARALLELISM", 4)?;

        if environment == "production" {
            if memory_kib < MIN_ARGON2_MEMORY_KIB {
                return Err(ConfigError::InsecureConfig {
                    key: "PKI_ARGON2_MEMORY_KIB".into(),
                    reason: format!("must be >= {MIN_ARGON2_MEMORY_KIB} KiB in production"),
                });
            }
            if iterations < MIN_ARGON2_ITERATIONS {
                return Err(ConfigError::InsecureConfig {
                    key: "PKI_ARGON2_ITERATIONS".into(),
                    reason: format!("must be >= {MIN_ARGON2_ITERATIONS} in production"),
                });
            }
        }

        let threshold_t = parse_u16_or("PKI_BREAKGLASS_THRESHOLD_T", 3)?;
        let total_custodians_n = parse_u16_or("PKI_BREAKGLASS_TOTAL_N", 5)?;
        if threshold_t < 2 || threshold_t > total_custodians_n {
            return Err(ConfigError::InsecureConfig {
                key: "PKI_BREAKGLASS_THRESHOLD_T".into(),
                reason: "threshold t must satisfy 2 <= t <= n for Break-Glass quorum".into(),
            });
        }

        let breakglass = BreakGlassConfig {
            threshold_t,
            total_custodians_n,
            frost_group_verifying_key_hex: env::var("PKI_BREAKGLASS_FROST_PUBKEY_HEX").ok(),
            max_payload_ttl_secs: parse_i64_or("PKI_BREAKGLASS_MAX_TTL_SECS", 300)?,
        };

        Ok(Self {
            service_name,
            bind_addr,
            environment,
            log_level,
            shutdown_grace_secs,
            tls,
            hsm,
            database,
            redis_url: env::var("REDIS_URL").ok().map(SecretString::from),
            argon2: Argon2Config {
                memory_kib,
                iterations,
                parallelism,
            },
            breakglass,
        })
    }
}

fn env_or(key: &str, default: &str) -> String {
    env::var(key).unwrap_or_else(|_| default.to_string())
}

fn parse_bool_or(key: &str, default: bool) -> Result<bool, ConfigError> {
    match env::var(key) {
        Ok(val) => match val.to_ascii_lowercase().as_str() {
            "true" | "1" | "yes" => Ok(true),
            "false" | "0" | "no" => Ok(false),
            _ => Err(ConfigError::InvalidVar {
                key: key.into(),
                reason: format!("expected boolean, got '{val}'"),
            }),
        },
        Err(_) => Ok(default),
    }
}

fn parse_u16_or(key: &str, default: u16) -> Result<u16, ConfigError> {
    match env::var(key) {
        Ok(val) => val.parse::<u16>().map_err(|e| ConfigError::InvalidVar {
            key: key.into(),
            reason: format!("{e}"),
        }),
        Err(_) => Ok(default),
    }
}

fn parse_u32_or(key: &str, default: u32) -> Result<u32, ConfigError> {
    match env::var(key) {
        Ok(val) => val.parse::<u32>().map_err(|e| ConfigError::InvalidVar {
            key: key.into(),
            reason: format!("{e}"),
        }),
        Err(_) => Ok(default),
    }
}

fn parse_u64_or(key: &str, default: u64) -> Result<u64, ConfigError> {
    match env::var(key) {
        Ok(val) => val.parse::<u64>().map_err(|e| ConfigError::InvalidVar {
            key: key.into(),
            reason: format!("{e}"),
        }),
        Err(_) => Ok(default),
    }
}

fn parse_i64_or(key: &str, default: i64) -> Result<i64, ConfigError> {
    match env::var(key) {
        Ok(val) => val.parse::<i64>().map_err(|e| ConfigError::InvalidVar {
            key: key.into(),
            reason: format!("{e}"),
        }),
        Err(_) => Ok(default),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn default_dev_config_validates() {
        let cfg = ServiceConfig::from_env("test-svc", "127.0.0.1:8443")
            .expect("default dev config must succeed");
        assert!(cfg.tls.enforce_tls13_only);
        assert!(cfg.tls.pq_groups.contains("X25519MLKEM768"));
        assert_eq!(cfg.breakglass.threshold_t, 3);
        assert_eq!(cfg.breakglass.total_custodians_n, 5);
    }
}
