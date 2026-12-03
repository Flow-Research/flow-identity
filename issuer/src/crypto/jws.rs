use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use base64::Engine;
use chrono::Utc;
use ed25519_dalek::{Signature, Signer, Verifier, VerifyingKey};
use serde::{Deserialize, Serialize};
use serde_json::Value;

use crate::crypto::keys::ActiveSigningKey;
use crate::error::AppError;

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ActorClaim {
    pub sub: String,
    pub subject_kind: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct FlowAccessTokenClaims {
    pub iss: String,
    pub sub: String,
    pub subject_kind: String,
    pub aud: Value,
    pub jti: String,
    pub azp: String,
    pub typ: String,
    pub scope: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub email: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub email_verified: Option<bool>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub name: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub space_id: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub delegation_id: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub act: Option<ActorClaim>,
    pub iat: i64,
    pub exp: i64,
}

pub fn sign_flow_jwt(key: &ActiveSigningKey, claims: &FlowAccessTokenClaims) -> Result<String, AppError> {
    let header = serde_json::json!({
        "alg": "EdDSA",
        "typ": "JWT",
        "kid": key.kid,
    });
    let h = URL_SAFE_NO_PAD.encode(
        serde_json::to_vec(&header).map_err(|e| AppError::Internal(e.to_string()))?,
    );
    let p = URL_SAFE_NO_PAD.encode(
        serde_json::to_vec(claims).map_err(|e| AppError::Internal(e.to_string()))?,
    );
    let signing_input = format!("{h}.{p}");
    let sig = key.signing_key.sign(signing_input.as_bytes());
    let s = URL_SAFE_NO_PAD.encode(sig.to_bytes());
    Ok(format!("{signing_input}.{s}"))
}

#[derive(Debug, Deserialize)]
struct UnverifiedHeader {
    alg: String,
    kid: Option<String>,
    #[serde(default)]
    crit: Option<Value>,
    #[serde(default)]
    jku: Option<Value>,
    #[serde(default)]
    jwk: Option<Value>,
}

#[derive(Debug, Deserialize)]
pub struct VerifiedAssertion {
    pub iss: String,
    pub sub: String,
    pub aud: String,
    pub jti: String,
    pub iat: i64,
    pub exp: i64,
    pub kid: String,
}

pub fn parse_unverified_assertion_header(assertion: &str) -> Result<String, AppError> {
    if assertion.len() > 8192 || !assertion.is_ascii() {
        return Err(AppError::Unauthorized("invalid client assertion".into()));
    }
    let parts: Vec<&str> = assertion.split('.').collect();
    if parts.len() != 3 {
        return Err(AppError::Unauthorized("malformed JWT assertion".into()));
    }
    let header_bytes = URL_SAFE_NO_PAD
        .decode(parts[0])
        .map_err(|_| AppError::Unauthorized("malformed assertion header".into()))?;
    let header: UnverifiedHeader = serde_json::from_slice(&header_bytes)
        .map_err(|_| AppError::Unauthorized("invalid assertion header JSON".into()))?;
    if header.alg != "EdDSA" || header.crit.is_some() || header.jku.is_some() || header.jwk.is_some() {
        return Err(AppError::Unauthorized("unsupported assertion header".into()));
    }
    header
        .kid
        .filter(|k| !k.is_empty() && k.len() <= 128)
        .ok_or_else(|| AppError::Unauthorized("missing assertion kid".into()))
}

pub fn verifying_key_from_jwk(jwk: &Value) -> Result<VerifyingKey, AppError> {
    let kty = jwk.get("kty").and_then(Value::as_str);
    let crv = jwk.get("crv").and_then(Value::as_str);
    let x = jwk.get("x").and_then(Value::as_str);
    if kty != Some("OKP") || crv != Some("Ed25519") {
        return Err(AppError::BadRequest("only OKP/Ed25519 public JWKs are supported".into()));
    }
    let x_str = x.ok_or_else(|| AppError::BadRequest("missing JWK x coordinate".into()))?;
    let raw = URL_SAFE_NO_PAD
        .decode(x_str)
        .map_err(|_| AppError::BadRequest("invalid base64url JWK x coordinate".into()))?;
    let bytes: [u8; 32] = raw
        .try_into()
        .map_err(|_| AppError::BadRequest("Ed25519 public key must be 32 bytes".into()))?;
    VerifyingKey::from_bytes(&bytes)
        .map_err(|_| AppError::BadRequest("invalid Ed25519 public key".into()))
}

pub fn verify_ed25519_assertion(
    assertion: &str,
    expected_aud: &str,
    expected_sub: &str,
    jwk: &Value,
) -> Result<VerifiedAssertion, AppError> {
    let kid = parse_unverified_assertion_header(assertion)?;
    let parts: Vec<&str> = assertion.split('.').collect();
    let signing_input = format!("{}.{}", parts[0], parts[1]);
    let sig_bytes = URL_SAFE_NO_PAD
        .decode(parts[2])
        .map_err(|_| AppError::Unauthorized("invalid assertion signature encoding".into()))?;
    let sig_arr: [u8; 64] = sig_bytes
        .try_into()
        .map_err(|_| AppError::Unauthorized("invalid Ed25519 signature length".into()))?;
    let signature = Signature::from_bytes(&sig_arr);
    let vk = verifying_key_from_jwk(jwk)
        .map_err(|_| AppError::Unauthorized("invalid registered public key".into()))?;
    vk.verify(signing_input.as_bytes(), &signature)
        .map_err(|_| AppError::Unauthorized("assertion signature verification failed".into()))?;

    let payload_bytes = URL_SAFE_NO_PAD
        .decode(parts[1])
        .map_err(|_| AppError::Unauthorized("invalid assertion payload encoding".into()))?;
    let payload: Value = serde_json::from_slice(&payload_bytes)
        .map_err(|_| AppError::Unauthorized("invalid assertion payload JSON".into()))?;

    let iss = payload.get("iss").and_then(Value::as_str).unwrap_or_default().to_string();
    let sub = payload.get("sub").and_then(Value::as_str).unwrap_or_default().to_string();
    let aud = payload.get("aud").and_then(Value::as_str).unwrap_or_default().to_string();
    let jti = payload.get("jti").and_then(Value::as_str).unwrap_or_default().to_string();
    let iat = payload.get("iat").and_then(Value::as_i64).unwrap_or(0);
    let exp = payload.get("exp").and_then(Value::as_i64).unwrap_or(0);

    let now = Utc::now().timestamp();
    if iss != expected_sub || sub != expected_sub {
        return Err(AppError::Unauthorized("assertion subject mismatch".into()));
    }
    if aud != expected_aud {
        return Err(AppError::Unauthorized("assertion audience mismatch".into()));
    }
    if jti.is_empty() || jti.len() > 128 {
        return Err(AppError::Unauthorized("assertion jti is required".into()));
    }
    if iat <= 0 || exp <= iat || (exp - iat) > 60 || now > exp + 10 || iat > now + 30 {
        return Err(AppError::Unauthorized("assertion lifetime is invalid or expired".into()));
    }

    Ok(VerifiedAssertion {
        iss,
        sub,
        aud,
        jti,
        iat,
        exp,
        kid,
    })
}

pub fn peek_jwt_alg_and_kid(token: &str) -> Result<(String, String), AppError> {
    if token.len() > 16_384 || !token.is_ascii() {
        return Err(AppError::Unauthorized("invalid token".into()));
    }
    let parts: Vec<&str> = token.split('.').collect();
    if parts.len() != 3 {
        return Err(AppError::Unauthorized("malformed JWT".into()));
    }
    let header_bytes = URL_SAFE_NO_PAD
        .decode(parts[0])
        .map_err(|_| AppError::Unauthorized("malformed JWT header".into()))?;
    let header: UnverifiedHeader = serde_json::from_slice(&header_bytes)
        .map_err(|_| AppError::Unauthorized("invalid JWT header JSON".into()))?;
    if header.crit.is_some() || header.jku.is_some() || header.jwk.is_some() {
        return Err(AppError::Unauthorized("unsupported JWT header".into()));
    }
    let kid = header
        .kid
        .filter(|k| !k.is_empty() && k.len() <= 128)
        .ok_or_else(|| AppError::Unauthorized("missing JWT kid".into()))?;
    Ok((header.alg, kid))
}

pub fn verify_flow_jwt(
    token: &str,
    expected_issuer: &str,
    jwk: &Value,
) -> Result<FlowAccessTokenClaims, AppError> {
    let (alg, _kid) = peek_jwt_alg_and_kid(token)?;
    if alg != "EdDSA" {
        return Err(AppError::Unauthorized("Flow token must use EdDSA".into()));
    }
    let parts: Vec<&str> = token.split('.').collect();
    let signing_input = format!("{}.{}", parts[0], parts[1]);
    let sig_bytes = URL_SAFE_NO_PAD
        .decode(parts[2])
        .map_err(|_| AppError::Unauthorized("invalid token signature encoding".into()))?;
    let sig_arr: [u8; 64] = sig_bytes
        .try_into()
        .map_err(|_| AppError::Unauthorized("invalid Ed25519 signature length".into()))?;
    let signature = Signature::from_bytes(&sig_arr);
    let vk = verifying_key_from_jwk(jwk)
        .map_err(|_| AppError::Unauthorized("invalid issuer public key".into()))?;
    vk.verify(signing_input.as_bytes(), &signature)
        .map_err(|_| AppError::Unauthorized("Flow token signature verification failed".into()))?;

    let payload_bytes = URL_SAFE_NO_PAD
        .decode(parts[1])
        .map_err(|_| AppError::Unauthorized("invalid token payload encoding".into()))?;
    let claims: FlowAccessTokenClaims = serde_json::from_slice(&payload_bytes)
        .map_err(|_| AppError::Unauthorized("invalid Flow token claims".into()))?;

    let now = Utc::now().timestamp();
    if claims.iss != expected_issuer {
        return Err(AppError::Unauthorized("Flow token issuer mismatch".into()));
    }
    if claims.exp <= now || claims.iat <= 0 || claims.iat > now + 30 || claims.exp <= claims.iat {
        return Err(AppError::Unauthorized("Flow token is expired or invalid".into()));
    }
    Ok(claims)
}

pub fn verify_detached_ed25519_proof(jwk: &Value, message: &[u8], signature_b64url: &str) -> Result<(), AppError> {
    let vk = verifying_key_from_jwk(jwk)?;
    let sig_bytes = URL_SAFE_NO_PAD
        .decode(signature_b64url)
        .map_err(|_| AppError::BadRequest("invalid proof signature encoding".into()))?;
    let sig_arr: [u8; 64] = sig_bytes
        .try_into()
        .map_err(|_| AppError::BadRequest("proof signature must be 64 bytes".into()))?;
    let sig = Signature::from_bytes(&sig_arr);
    vk.verify(message, &sig)
        .map_err(|_| AppError::Unauthorized("proof of possession signature failed".into()))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::crypto::keys::ed25519_public_jwk;
    use ed25519_dalek::SigningKey;
    use rand::rngs::OsRng;

    #[test]
    fn sign_and_verify_rfc7523_assertion() {
        let sk = SigningKey::generate(&mut OsRng);
        let jwk = ed25519_public_jwk("key_test", &sk);
        let now = Utc::now().timestamp();
        let header = URL_SAFE_NO_PAD.encode(
            serde_json::to_vec(&serde_json::json!({"alg": "EdDSA", "kid": "key_test"})).unwrap(),
        );
        let payload = URL_SAFE_NO_PAD.encode(
            serde_json::to_vec(&serde_json::json!({
                "iss": "sub_123",
                "sub": "sub_123",
                "aud": "https://identity.flowresearch.tech/v1/tokens/exchange",
                "jti": "jti_1",
                "iat": now,
                "exp": now + 60
            }))
            .unwrap(),
        );
        let input = format!("{header}.{payload}");
        let sig = URL_SAFE_NO_PAD.encode(sk.sign(input.as_bytes()).to_bytes());
        let jwt = format!("{input}.{sig}");

        let verified = verify_ed25519_assertion(
            &jwt,
            "https://identity.flowresearch.tech/v1/tokens/exchange",
            "sub_123",
            &jwk,
        )
        .unwrap();
        assert_eq!(verified.jti, "jti_1");
        assert_eq!(verified.sub, "sub_123");
    }
}
