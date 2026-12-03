use std::collections::HashMap;
use std::fs;
use std::path::Path;
use std::sync::Arc;
use std::time::{Duration, Instant};

use base64::engine::general_purpose::STANDARD as BASE64_STANDARD;
use base64::Engine;
use jsonwebtoken::jwk::JwkSet;
use jsonwebtoken::{decode, decode_header, Algorithm, DecodingKey, Validation};
use serde::Deserialize;
use tokio::sync::RwLock;

use crate::error::AppError;

#[derive(Debug, Clone)]
pub struct VerifiedKeycloakUser {
    pub issuer: String,
    pub sub: String,
    pub aud: Option<serde_json::Value>,
    pub azp: Option<String>,
    pub email: Option<String>,
    pub email_verified: bool,
    pub name: Option<String>,
    pub subject_kind: String,
    pub scopes: Vec<String>,
    pub iat: i64,
    pub exp: i64,
}

#[derive(Debug, Deserialize)]
struct KeycloakClaims {
    iss: String,
    sub: String,
    #[serde(default)]
    aud: Option<serde_json::Value>,
    #[serde(default)]
    azp: Option<String>,
    #[serde(default)]
    email: Option<String>,
    #[serde(default)]
    email_verified: Option<bool>,
    #[serde(default)]
    name: Option<String>,
    #[serde(default)]
    subject_kind: Option<String>,
    #[serde(default)]
    scope: Option<String>,
    #[serde(default)]
    iat: i64,
    #[serde(default)]
    exp: i64,
}

struct CachedKeys {
    keys: HashMap<String, (Algorithm, DecodingKey)>,
    expires_at: Instant,
    next_refresh: Instant,
}

#[derive(Clone)]
pub struct KeycloakVerifier {
    issuer: String,
    jwks_url: String,
    http: reqwest::Client,
    cache: Arc<RwLock<CachedKeys>>,
}

impl KeycloakVerifier {
    pub fn new(
        issuer: String,
        jwks_url: String,
        ca_cert_file: Option<&Path>,
    ) -> Result<Self, AppError> {
        let mut builder = reqwest::Client::builder()
            .timeout(Duration::from_secs(8))
            .redirect(reqwest::redirect::Policy::none());
        if let Some(path) = ca_cert_file {
            let pem = fs::read(path)
                .map_err(|e| AppError::Internal(format!("failed to read Keycloak CA cert: {e}")))?;
            let cert = reqwest::Certificate::from_pem(&pem)
                .map_err(|e| AppError::Internal(format!("invalid Keycloak CA cert PEM: {e}")))?;
            builder = builder.add_root_certificate(cert);
        }
        let http = builder
            .build()
            .map_err(|e| AppError::Internal(format!("failed to build HTTP client: {e}")))?;
        let now = Instant::now();
        Ok(Self {
            issuer,
            jwks_url,
            http,
            cache: Arc::new(RwLock::new(CachedKeys {
                keys: HashMap::new(),
                expires_at: now,
                next_refresh: now,
            })),
        })
    }

    async fn get_key(&self, kid: &str) -> Result<(Algorithm, DecodingKey), AppError> {
        {
            let guard = self.cache.read().await;
            if Instant::now() < guard.expires_at {
                if let Some(found) = guard.keys.get(kid) {
                    return Ok(found.clone());
                }
            }
        }

        let mut guard = self.cache.write().await;
        let now = Instant::now();
        if now < guard.expires_at {
            if let Some(found) = guard.keys.get(kid) {
                return Ok(found.clone());
            }
        }
        if now < guard.next_refresh {
            if now >= guard.expires_at {
                return Err(AppError::UpstreamUnavailable("Keycloak JWKS unavailable".into()));
            }
            return Err(AppError::Unauthorized("unknown signing key".into()));
        }
        guard.next_refresh = now + Duration::from_secs(5);

        let resp = self
            .http
            .get(&self.jwks_url)
            .send()
            .await
            .map_err(|e| AppError::UpstreamUnavailable(format!("Keycloak JWKS fetch failed: {e}")))?;
        if !resp.status().is_success() {
            return Err(AppError::UpstreamUnavailable("Keycloak JWKS non-200 response".into()));
        }
        let jwks: JwkSet = resp
            .json()
            .await
            .map_err(|_| AppError::UpstreamUnavailable("invalid Keycloak JWKS JSON".into()))?;

        let mut parsed = HashMap::new();
        for jwk in &jwks.keys {
            if jwk.common.public_key_use.as_ref().map(|u| format!("{u:?}")).as_deref() != Some("Signature") {
                continue;
            }
            let Some(ref key_id) = jwk.common.key_id else {
                continue;
            };
            let alg = match jwk.common.key_algorithm {
                Some(jsonwebtoken::jwk::KeyAlgorithm::RS256) => Algorithm::RS256,
                Some(jsonwebtoken::jwk::KeyAlgorithm::ES256) => Algorithm::ES256,
                Some(jsonwebtoken::jwk::KeyAlgorithm::EdDSA) => Algorithm::EdDSA,
                _ => continue,
            };
            if let Ok(decoding_key) = DecodingKey::from_jwk(jwk) {
                parsed.insert(key_id.clone(), (alg, decoding_key));
            }
        }
        if parsed.is_empty() {
            return Err(AppError::UpstreamUnavailable("Keycloak JWKS has no supported signing keys".into()));
        }
        guard.keys = parsed;
        guard.expires_at = now + Duration::from_secs(300);

        guard
            .keys
            .get(kid)
            .cloned()
            .ok_or_else(|| AppError::Unauthorized("unknown Keycloak signing key".into()))
    }

    pub async fn verify(&self, token: &str) -> Result<VerifiedKeycloakUser, AppError> {
        if token.len() > 16_384 || !token.is_ascii() {
            return Err(AppError::Unauthorized("invalid bearer token".into()));
        }
        let header = decode_header(token)
            .map_err(|_| AppError::Unauthorized("malformed JWT header".into()))?;
        let kid = header
            .kid
            .filter(|k| !k.is_empty() && k.len() <= 128)
            .ok_or_else(|| AppError::Unauthorized("missing kid in JWT header".into()))?;
        let (alg, key) = self.get_key(&kid).await?;
        if header.alg != alg {
            return Err(AppError::Unauthorized("JWT algorithm does not match JWK".into()));
        }
        let mut validation = Validation::new(alg);
        validation.set_issuer(&[&self.issuer]);
        validation.validate_aud = false;
        validation.validate_exp = true;
        validation.leeway = 30;

        let data = decode::<KeycloakClaims>(token, &key, &validation)
            .map_err(|_| AppError::Unauthorized("Keycloak token verification failed".into()))?;

        let claims = data.claims;
        if claims.sub.is_empty() || claims.sub.len() > 200 {
            return Err(AppError::Unauthorized("invalid token subject".into()));
        }
        let scopes = claims
            .scope
            .unwrap_or_default()
            .split_whitespace()
            .map(ToString::to_string)
            .collect();
        Ok(VerifiedKeycloakUser {
            issuer: claims.iss,
            sub: claims.sub,
            aud: claims.aud,
            azp: claims.azp,
            email: claims.email,
            email_verified: claims.email_verified.unwrap_or(false),
            name: claims.name,
            subject_kind: claims.subject_kind.unwrap_or_else(|| "human".to_string()),
            scopes,
            iat: claims.iat,
            exp: claims.exp,
        })
    }

    /// Proxy a standard OAuth2 form-encoded token request to Keycloak's token endpoint.
    pub async fn proxy_token_endpoint(
        &self,
        form_body: Vec<u8>,
        basic_auth_header: Option<&str>,
    ) -> Result<(u16, serde_json::Value), AppError> {
        let url = format!("{}/protocol/openid-connect/token", self.issuer);
        let mut req = self
            .http
            .post(&url)
            .header(reqwest::header::CONTENT_TYPE, "application/x-www-form-urlencoded")
            .body(form_body);
        if let Some(auth) = basic_auth_header {
            req = req.header(reqwest::header::AUTHORIZATION, auth);
        }
        let resp = req
            .send()
            .await
            .map_err(|e| AppError::UpstreamUnavailable(format!("Keycloak token proxy failed: {e}")))?;
        let status = resp.status().as_u16();
        let body: serde_json::Value = resp
            .json()
            .await
            .map_err(|_| AppError::UpstreamUnavailable("invalid Keycloak token JSON".into()))?;
        Ok((status, body))
    }

    /// Verify a confidential OAuth2 client's HTTP Basic credentials against Keycloak's
    /// token introspection endpoint (returns the verified `client_id` on HTTP 200).
    pub async fn verify_confidential_client(&self, basic_auth_header: &str) -> Result<String, AppError> {
        let encoded = basic_auth_header
            .strip_prefix("Basic ")
            .map(str::trim)
            .filter(|v| !v.is_empty())
            .ok_or_else(|| AppError::Unauthorized("Basic client authentication required".into()))?;
        let decoded = BASE64_STANDARD
            .decode(encoded)
            .map_err(|_| AppError::Unauthorized("invalid Basic authentication encoding".into()))?;
        let creds = String::from_utf8(decoded)
            .map_err(|_| AppError::Unauthorized("invalid Basic authentication UTF-8".into()))?;
        let (client_id, client_secret) = creds
            .split_once(':')
            .ok_or_else(|| AppError::Unauthorized("malformed Basic credentials".into()))?;
        if client_id.is_empty() || client_secret.is_empty() {
            return Err(AppError::Unauthorized("empty client credentials".into()));
        }

        let url = format!("{}/protocol/openid-connect/token/introspect", self.issuer);
        let resp = self
            .http
            .post(&url)
            .header(reqwest::header::AUTHORIZATION, basic_auth_header)
            .header(reqwest::header::CONTENT_TYPE, "application/x-www-form-urlencoded")
            .body("token=client-auth-check")
            .send()
            .await
            .map_err(|e| AppError::UpstreamUnavailable(format!("Keycloak client auth failed: {e}")))?;
        if resp.status().as_u16() == 200 {
            Ok(client_id.to_string())
        } else if resp.status().as_u16() == 401 || resp.status().as_u16() == 400 {
            Err(AppError::Unauthorized("invalid confidential client credentials".into()))
        } else {
            Err(AppError::UpstreamUnavailable("Keycloak client authentication unavailable".into()))
        }
    }
}
