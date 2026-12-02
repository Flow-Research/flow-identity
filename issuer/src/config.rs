use std::fs;
use std::net::SocketAddr;
use std::path::PathBuf;

use thiserror::Error;

#[derive(Debug, Error)]
pub enum ConfigError {
    #[error("missing required configuration: {0}")]
    Missing(&'static str),
    #[error("invalid configuration for {0}: {1}")]
    Invalid(&'static str, String),
    #[error("failed to read secret file for {0}: {1}")]
    SecretRead(&'static str, std::io::Error),
}

#[derive(Clone, Debug)]
pub struct Config {
    pub listen_addr: SocketAddr,
    pub issuer_url: String,
    pub database_url: String,
    pub kek_bytes: [u8; 32],
    pub kek_id: String,
    pub keycloak_issuer: String,
    pub keycloak_jwks_url: String,
    pub keycloak_ca_cert_file: Option<PathBuf>,
    pub token_ttl_seconds: i64,
    pub allowed_audiences: Vec<String>,
}

fn read_secret_or_env(file_var: &'static str, direct_var: &'static str) -> Result<String, ConfigError> {
    if let Ok(path) = std::env::var(file_var) {
        if !path.trim().is_empty() {
            let content = fs::read_to_string(&path).map_err(|e| ConfigError::SecretRead(file_var, e))?;
            let trimmed = content.trim().to_string();
            if trimmed.is_empty() {
                return Err(ConfigError::Invalid(file_var, "file is empty".into()));
            }
            return Ok(trimmed);
        }
    }
    std::env::var(direct_var)
        .ok()
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty())
        .ok_or(ConfigError::Missing(file_var))
}

impl Config {
    pub fn from_env() -> Result<Self, ConfigError> {
        let listen_raw = std::env::var("FLOW_ISSUER_LISTEN_ADDR")
            .unwrap_or_else(|_| "127.0.0.1:18080".to_string());
        let listen_addr: SocketAddr = listen_raw
            .parse()
            .map_err(|e| ConfigError::Invalid("FLOW_ISSUER_LISTEN_ADDR", format!("{e}")))?;

        let issuer_url = std::env::var("FLOW_ISSUER_URL")
            .unwrap_or_else(|_| "https://identity.flowresearch.tech".to_string())
            .trim_end_matches('/')
            .to_string();
        if !issuer_url.starts_with("https://") && !issuer_url.starts_with("http://127.0.0.1") {
            return Err(ConfigError::Invalid(
                "FLOW_ISSUER_URL",
                "must be an HTTPS URL (or loopback HTTP for tests)".into(),
            ));
        }

        let database_url = read_secret_or_env("FLOW_ISSUER_DATABASE_URL_FILE", "FLOW_ISSUER_DATABASE_URL")?;

        let kek_hex = read_secret_or_env("FLOW_ISSUER_KEK_FILE", "FLOW_ISSUER_KEK_HEX")?;
        let kek_vec = hex::decode(&kek_hex)
            .map_err(|e| ConfigError::Invalid("FLOW_ISSUER_KEK", format!("invalid hex: {e}")))?;
        let kek_bytes: [u8; 32] = kek_vec
            .try_into()
            .map_err(|_| ConfigError::Invalid("FLOW_ISSUER_KEK", "must be exactly 32 bytes (64 hex chars)".into()))?;

        let kek_id = std::env::var("FLOW_ISSUER_KEK_ID").unwrap_or_else(|_| "kek-v1".to_string());

        let keycloak_issuer = std::env::var("FLOW_ISSUER_KEYCLOAK_ISSUER")
            .unwrap_or_else(|_| "https://identity.flowresearch.tech/realms/flow".to_string())
            .trim_end_matches('/')
            .to_string();

        let keycloak_jwks_url = std::env::var("FLOW_ISSUER_KEYCLOAK_JWKS_URL")
            .unwrap_or_else(|_| format!("{keycloak_issuer}/protocol/openid-connect/certs"));

        let keycloak_ca_cert_file = std::env::var("FLOW_ISSUER_KEYCLOAK_CA_CERT_FILE")
            .ok()
            .filter(|s| !s.trim().is_empty())
            .map(PathBuf::from);

        let token_ttl_seconds: i64 = std::env::var("FLOW_ISSUER_TOKEN_TTL_SECONDS")
            .unwrap_or_else(|_| "300".to_string())
            .parse()
            .map_err(|e| ConfigError::Invalid("FLOW_ISSUER_TOKEN_TTL_SECONDS", format!("{e}")))?;
        if !(30..=900).contains(&token_ttl_seconds) {
            return Err(ConfigError::Invalid(
                "FLOW_ISSUER_TOKEN_TTL_SECONDS",
                "must be between 30 and 900 seconds".into(),
            ));
        }

        let allowed_audiences = std::env::var("FLOW_ISSUER_ALLOWED_AUDIENCES")
            .unwrap_or_else(|_| "workstream-api,garden,harnessy,jarvis".to_string())
            .split(',')
            .map(|s| s.trim().to_string())
            .filter(|s| !s.is_empty())
            .collect();

        Ok(Self {
            listen_addr,
            issuer_url,
            database_url,
            kek_bytes,
            kek_id,
            keycloak_issuer,
            keycloak_jwks_url,
            keycloak_ca_cert_file,
            token_ttl_seconds,
            allowed_audiences,
        })
    }
}
