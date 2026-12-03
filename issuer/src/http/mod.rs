use std::collections::HashSet;
use std::sync::Arc;

use axum::body::Bytes;
use axum::extract::{Path, State};
use axum::http::{HeaderMap, StatusCode};
use axum::response::{IntoResponse, Response};
use axum::routing::{get, post};
use axum::{Json, Router};
use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use sqlx::{PgPool, Row};
use uuid::Uuid;

use crate::config::Config;
use crate::crypto::jws::{
    parse_unverified_assertion_header, peek_jwt_alg_and_kid, sign_flow_jwt,
    verify_detached_ed25519_proof, verify_ed25519_assertion, verify_flow_jwt, ActorClaim,
    FlowAccessTokenClaims,
};
use crate::crypto::keycloak::{KeycloakVerifier, VerifiedKeycloakUser};
use crate::crypto::keys::{published_jwks, ActiveSigningKey};
use crate::error::AppError;
use crate::ids::{format_id, new_uuid, parse_id};
use crate::store;

#[derive(Clone)]
pub struct AppState {
    pub config: Config,
    pub pool: PgPool,
    pub signing_key: ActiveSigningKey,
    pub keycloak: KeycloakVerifier,
}

pub fn router(state: Arc<AppState>) -> Router {
    Router::new()
        .route("/health/ready", get(health_ready))
        .route("/.well-known/openid-configuration", get(openid_configuration))
        .route("/.well-known/oauth-authorization-server", get(openid_configuration))
        .route("/.well-known/jwks.json", get(jwks))
        .route("/protocol/openid-connect/certs", get(jwks))
        .route("/protocol/openid-connect/token", post(exchange_token))
        .route("/v1/subjects/resolve", post(resolve_subject))
        .route("/v1/subjects", post(create_subject))
        .route("/v1/subjects/me", get(get_me))
        .route("/v1/subjects/merge", post(merge_subjects))
        .route("/v1/bindings/local-key", post(bind_local_key))
        .route("/v1/bindings/{id}/revoke", post(revoke_binding))
        .route("/v1/delegations", post(create_delegation))
        .route("/v1/delegations/{id}/revoke", post(revoke_delegation))
        .route("/v1/attestations", post(create_attestation).get(list_attestations))
        .route("/v1/tokens/exchange", post(exchange_token))
        .with_state(state)
}

fn extract_bearer(headers: &HeaderMap) -> Result<&str, AppError> {
    let raw = headers
        .get(axum::http::header::AUTHORIZATION)
        .and_then(|v| v.to_str().ok())
        .ok_or_else(|| AppError::Unauthorized("missing Authorization header".into()))?;
    raw.strip_prefix("Bearer ")
        .filter(|t| !t.is_empty())
        .ok_or_else(|| AppError::Unauthorized("Authorization header must use Bearer token".into()))
}

async fn authenticate_keycloak_subject(
    state: &AppState,
    headers: &HeaderMap,
) -> Result<(VerifiedKeycloakUser, store::PortableSubject), AppError> {
    let bearer = extract_bearer(headers)?;
    let kc = state.keycloak.verify(bearer).await?;
    let (subject, _) = store::resolve_or_create_keycloak_subject(
        &state.pool,
        &kc.issuer,
        &kc.sub,
        &kc.subject_kind,
    )
    .await?;
    Ok((kc, subject))
}

async fn health_ready(State(state): State<Arc<AppState>>) -> Result<Json<Value>, AppError> {
    sqlx::query("SELECT 1").execute(&state.pool).await?;
    Ok(Json(json!({
        "status": "ok",
        "issuer": state.config.issuer_url,
        "active_kid": state.signing_key.kid,
    })))
}

async fn openid_configuration(State(state): State<Arc<AppState>>) -> Json<Value> {
    let base = &state.config.issuer_url;
    let kc = &state.config.keycloak_issuer;
    Json(json!({
        "issuer": base,
        "jwks_uri": format!("{base}/.well-known/jwks.json"),
        "token_endpoint": format!("{base}/v1/tokens/exchange"),
        "authorization_endpoint": format!("{kc}/protocol/openid-connect/auth"),
        "device_authorization_endpoint": format!("{kc}/protocol/openid-connect/auth/device"),
        "end_session_endpoint": format!("{kc}/protocol/openid-connect/logout"),
        "revocation_endpoint": format!("{kc}/protocol/openid-connect/revoke"),
        "response_types_supported": ["code"],
        "grant_types_supported": [
            "authorization_code",
            "refresh_token",
            "urn:ietf:params:oauth:grant-type:token-exchange",
            "urn:ietf:params:oauth:grant-type:jwt-bearer",
            "urn:ietf:params:oauth:grant-type:device_code"
        ],
        "subject_types_supported": ["public", "pairwise"],
        "id_token_signing_alg_values_supported": ["EdDSA"],
        "code_challenge_methods_supported": ["S256"],
        "token_endpoint_auth_methods_supported": ["none", "client_secret_basic", "client_secret_post"],
        "scopes_supported": [
            "openid",
            "profile",
            "email",
            "offline_access",
            "workstream:access",
            "workstream-api-audience",
            "workstream-mcp-audience"
        ]
    }))
}

async fn jwks(State(state): State<Arc<AppState>>) -> Result<Json<Value>, AppError> {
    let doc = published_jwks(&state.pool).await?;
    Ok(Json(serde_json::to_value(doc).map_err(|e| AppError::Internal(e.to_string()))?))
}

async fn resolve_subject(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
) -> Result<Json<Value>, AppError> {
    let bearer = extract_bearer(&headers)?;
    let kc = state.keycloak.verify(bearer).await?;
    let (subject, created) = store::resolve_or_create_keycloak_subject(
        &state.pool,
        &kc.issuer,
        &kc.sub,
        &kc.subject_kind,
    )
    .await?;
    Ok(Json(json!({
        "issuer": state.config.issuer_url,
        "subject_id": subject.wire_id(),
        "subject_type": subject.subject_type,
        "status": subject.status,
        "created": created,
    })))
}

#[derive(Deserialize)]
struct CreateSubjectRequest {
    subject_type: String,
}

async fn create_subject(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    Json(body): Json<CreateSubjectRequest>,
) -> Result<Json<Value>, AppError> {
    let (_, caller) = authenticate_keycloak_subject(&state, &headers).await?;
    let created = store::create_non_human_subject(&state.pool, caller.id, &body.subject_type).await?;
    Ok(Json(json!({
        "issuer": state.config.issuer_url,
        "subject_id": created.wire_id(),
        "subject_type": created.subject_type,
        "status": created.status,
    })))
}

async fn get_me(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
) -> Result<Json<Value>, AppError> {
    let (_, subject) = authenticate_keycloak_subject(&state, &headers).await?;
    let bindings = sqlx::query(
        "SELECT id, provider, provider_issuer, external_subject, proof_status, metadata_json, created_at \
         FROM identity_bindings WHERE subject_id = $1 ORDER BY created_at ASC",
    )
    .bind(subject.id)
    .fetch_all(&state.pool)
    .await?;

    let mut binding_list = Vec::with_capacity(bindings.len());
    for row in bindings {
        let id: Uuid = row.try_get("id")?;
        binding_list.push(json!({
            "id": format_id("bnd", id),
            "provider": row.try_get::<String, _>("provider")?,
            "provider_issuer": row.try_get::<String, _>("provider_issuer")?,
            "external_subject": row.try_get::<String, _>("external_subject")?,
            "proof_status": row.try_get::<String, _>("proof_status")?,
            "metadata": row.try_get::<Value, _>("metadata_json")?,
            "created_at": row.try_get::<DateTime<Utc>, _>("created_at")?,
        }));
    }

    let delegations = sqlx::query(
        "SELECT id, from_subject_id, to_subject_id, space_id, audience, scopes, status, expires_at, created_at \
         FROM delegations WHERE from_subject_id = $1 OR to_subject_id = $1 ORDER BY created_at DESC",
    )
    .bind(subject.id)
    .fetch_all(&state.pool)
    .await?;

    let mut delegation_list = Vec::with_capacity(delegations.len());
    for row in delegations {
        let id: Uuid = row.try_get("id")?;
        let from_id: Uuid = row.try_get("from_subject_id")?;
        let to_id: Uuid = row.try_get("to_subject_id")?;
        let space_id: Option<Uuid> = row.try_get("space_id")?;
        delegation_list.push(json!({
            "id": format_id("del", id),
            "from_subject_id": format_id("sub", from_id),
            "to_subject_id": format_id("sub", to_id),
            "space_id": space_id.map(|s| format_id("sub", s)),
            "audience": row.try_get::<String, _>("audience")?,
            "scopes": row.try_get::<Vec<String>, _>("scopes")?,
            "status": row.try_get::<String, _>("status")?,
            "expires_at": row.try_get::<Option<DateTime<Utc>>, _>("expires_at")?,
            "created_at": row.try_get::<DateTime<Utc>, _>("created_at")?,
        }));
    }

    Ok(Json(json!({
        "issuer": state.config.issuer_url,
        "subject_id": subject.wire_id(),
        "subject_type": subject.subject_type,
        "status": subject.status,
        "bindings": binding_list,
        "delegations": delegation_list,
    })))
}

#[derive(Deserialize)]
struct BindLocalKeyRequest {
    target_subject_id: Option<String>,
    public_jwk: Value,
    proof_signature: String,
    label: Option<String>,
    created_by: Option<String>,
}

async fn bind_local_key(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    Json(body): Json<BindLocalKeyRequest>,
) -> Result<Json<Value>, AppError> {
    let (_, caller) = authenticate_keycloak_subject(&state, &headers).await?;
    let target = match body.target_subject_id {
        Some(ref raw) => {
            let id = parse_id("sub", raw)?;
            let resolved = store::resolve_canonical_subject(&state.pool, id).await?;
            if resolved.id != caller.id && resolved.subject_type != "agent" {
                return Err(AppError::Forbidden(
                    "can only bind local keys to yourself or an agent subject".into(),
                ));
            }
            resolved
        }
        None => caller.clone(),
    };

    // Proof of possession: the client signs "flow-bind:<issuer>:<target_subject_id>" with its private key.
    let challenge = format!("flow-bind:{}:{}", state.config.issuer_url, target.wire_id());
    verify_detached_ed25519_proof(&body.public_jwk, challenge.as_bytes(), &body.proof_signature)?;

    let (binding_id, kid) = store::register_local_key_binding(
        &state.pool,
        caller.id,
        target.id,
        &state.config.issuer_url,
        body.public_jwk,
        body.label.as_deref(),
    )
    .await?;

    Ok(Json(json!({
        "binding_id": format_id("bnd", binding_id),
        "kid": kid,
        "passport": {
            "version": 1,
            "issuer": state.config.issuer_url,
            "subjectId": target.wire_id(),
            "subjectType": target.subject_type,
            "createdBy": body.created_by.unwrap_or_else(|| "flow-cli".to_string()),
            "publicKeys": [{
                "kid": kid,
                "alg": "EdDSA",
                "status": "active",
                "privateKeyRef": format!("os-keychain://flowresearch.tech/{kid}"),
            }]
        }
    })))
}

async fn revoke_binding(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    Path(raw_id): Path<String>,
) -> Result<Json<Value>, AppError> {
    let (_, caller) = authenticate_keycloak_subject(&state, &headers).await?;
    let binding_id = parse_id("bnd", &raw_id)?;
    store::revoke_binding(&state.pool, caller.id, binding_id).await?;
    Ok(Json(json!({"binding_id": raw_id, "status": "revoked"})))
}

#[derive(Deserialize)]
struct CreateDelegationRequest {
    to_subject_id: String,
    space_id: Option<String>,
    audience: String,
    scopes: Vec<String>,
    expires_at: Option<DateTime<Utc>>,
}

async fn create_delegation(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    Json(body): Json<CreateDelegationRequest>,
) -> Result<Json<Value>, AppError> {
    let (_, caller) = authenticate_keycloak_subject(&state, &headers).await?;
    if !state.config.allowed_audiences.contains(&body.audience) {
        return Err(AppError::BadRequest("unsupported delegation audience".into()));
    }
    let to_id = parse_id("sub", &body.to_subject_id)?;
    let space_id = match body.space_id {
        Some(ref raw) => Some(parse_id("sub", raw)?),
        None => None,
    };
    let rec = store::create_delegation(
        &state.pool,
        caller.id,
        to_id,
        space_id,
        &body.audience,
        &body.scopes,
        body.expires_at,
    )
    .await?;
    Ok(Json(json!({
        "delegation_id": format_id("del", rec.id),
        "from_subject_id": format_id("sub", rec.from_subject_id),
        "to_subject_id": format_id("sub", rec.to_subject_id),
        "space_id": rec.space_id.map(|s| format_id("sub", s)),
        "audience": rec.audience,
        "scopes": rec.scopes,
        "status": rec.status,
        "expires_at": rec.expires_at,
    })))
}

async fn revoke_delegation(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    Path(raw_id): Path<String>,
) -> Result<Json<Value>, AppError> {
    let (_, caller) = authenticate_keycloak_subject(&state, &headers).await?;
    let delegation_id = parse_id("del", &raw_id)?;
    store::revoke_delegation(&state.pool, caller.id, delegation_id).await?;
    Ok(Json(json!({"delegation_id": raw_id, "status": "revoked"})))
}

#[derive(Deserialize)]
struct MergeSubjectsRequest {
    source_keycloak_token: String,
}

async fn merge_subjects(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    Json(body): Json<MergeSubjectsRequest>,
) -> Result<Json<Value>, AppError> {
    let (target_kc, target_subject) = authenticate_keycloak_subject(&state, &headers).await?;
    let source_kc = state.keycloak.verify(&body.source_keycloak_token).await?;
    let (source_subject, _) = store::resolve_or_create_keycloak_subject(
        &state.pool,
        &source_kc.issuer,
        &source_kc.sub,
        &source_kc.subject_kind,
    )
    .await?;
    store::merge_subjects_dual_proof(
        &state.pool,
        source_subject.id,
        target_subject.id,
        json!({
            "source_keycloak_sub": source_kc.sub,
            "target_keycloak_sub": target_kc.sub,
        }),
    )
    .await?;
    Ok(Json(json!({
        "merged_source_subject_id": source_subject.wire_id(),
        "canonical_subject_id": target_subject.wire_id(),
        "status": "merged",
    })))
}

#[derive(Deserialize)]
struct CreateAttestationRequest {
    subject_id: String,
    attestation_type: String,
    claims: Value,
}

async fn create_attestation(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    Json(body): Json<CreateAttestationRequest>,
) -> Result<Json<Value>, AppError> {
    let (_, caller) = authenticate_keycloak_subject(&state, &headers).await?;
    let target_id = parse_id("sub", &body.subject_id)?;
    let rec = store::create_attestation(
        &state.pool,
        caller.id,
        target_id,
        &body.attestation_type,
        body.claims,
    )
    .await?;
    Ok(Json(json!({
        "attestation_id": format_id("att", rec.id),
        "issuer_subject_id": format_id("sub", rec.issuer_subject_id),
        "subject_id": format_id("sub", rec.subject_id),
        "type": rec.attestation_type,
        "claims": rec.claims_json,
        "status": rec.status,
        "issued_at": rec.issued_at,
    })))
}

async fn list_attestations(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
) -> Result<Json<Value>, AppError> {
    let (_, caller) = authenticate_keycloak_subject(&state, &headers).await?;
    let rows = sqlx::query(
        "SELECT id, issuer_subject_id, subject_id, attestation_type, claims_json, status, issued_at \
         FROM credential_attestations WHERE subject_id = $1 ORDER BY issued_at DESC",
    )
    .bind(caller.id)
    .fetch_all(&state.pool)
    .await?;
    let mut items = Vec::with_capacity(rows.len());
    for row in rows {
        let id: Uuid = row.try_get("id")?;
        let issuer_id: Uuid = row.try_get("issuer_subject_id")?;
        let sub_id: Uuid = row.try_get("subject_id")?;
        items.push(json!({
            "attestation_id": format_id("att", id),
            "issuer_subject_id": format_id("sub", issuer_id),
            "subject_id": format_id("sub", sub_id),
            "type": row.try_get::<String, _>("attestation_type")?,
            "claims": row.try_get::<Value, _>("claims_json")?,
            "status": row.try_get::<String, _>("status")?,
            "issued_at": row.try_get::<DateTime<Utc>, _>("issued_at")?,
        }));
    }
    Ok(Json(json!({"attestations": items})))
}

#[derive(Deserialize)]
struct TokenExchangeRequest {
    grant_type: String,
    #[serde(default)]
    audience: Option<String>,
    #[serde(default)]
    scope: Option<String>,
    #[serde(default)]
    client_id: Option<String>,
    #[serde(default)]
    subject_token: Option<String>,
    #[serde(default)]
    client_assertion: Option<String>,
    #[serde(default)]
    delegation_id: Option<String>,
}

const ACCESS_TOKEN_TYPE: &str = "urn:ietf:params:oauth:token-type:access_token";

#[derive(Serialize)]
struct TokenExchangeResponse {
    access_token: String,
    issued_token_type: &'static str,
    token_type: &'static str,
    expires_in: i64,
    scope: String,
    subject_id: String,
}

async fn exchange_token(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    raw_body: Bytes,
) -> Result<Response, AppError> {
    let content_type = headers
        .get(axum::http::header::CONTENT_TYPE)
        .and_then(|v| v.to_str().ok())
        .unwrap_or("application/json");
    let is_form = content_type.starts_with("application/x-www-form-urlencoded");
    let body: TokenExchangeRequest = if is_form {
        serde_urlencoded::from_bytes(&raw_body)
            .map_err(|_| AppError::BadRequest("invalid form-encoded token request".into()))?
    } else {
        serde_json::from_slice(&raw_body)
            .map_err(|_| AppError::BadRequest("invalid JSON token request".into()))?
    };

    let now = Utc::now().timestamp();
    let exp = now + state.config.token_ttl_seconds;
    let client_id = body.client_id.clone().unwrap_or_else(|| "flow-cli".to_string());

    // Standard OAuth2 grants proxied through Keycloak and re-signed as Flow EdDSA portable-subject JWTs.
    if matches!(
        body.grant_type.as_str(),
        "authorization_code"
            | "refresh_token"
            | "urn:ietf:params:oauth:grant-type:device_code"
            | "password"
    ) {
        let form_bytes = if is_form {
            raw_body.to_vec()
        } else {
            return Err(AppError::BadRequest(
                "OAuth2 authorization_code/refresh_token/device_code/password grants require application/x-www-form-urlencoded".into(),
            ));
        };
        let basic_auth = headers
            .get(axum::http::header::AUTHORIZATION)
            .and_then(|v| v.to_str().ok());
        let (status, mut kc_resp) = state
            .keycloak
            .proxy_token_endpoint(form_bytes, basic_auth)
            .await?;
        if status != 200 {
            let code = StatusCode::from_u16(status).unwrap_or(StatusCode::BAD_GATEWAY);
            return Ok((code, Json(kc_resp)).into_response());
        }
        let kc_access = kc_resp
            .get("access_token")
            .and_then(Value::as_str)
            .ok_or_else(|| AppError::UpstreamUnavailable("Keycloak response missing access_token".into()))?;
        let kc = state.keycloak.verify(kc_access).await?;
        let (subject, _) = store::resolve_or_create_keycloak_subject(
            &state.pool,
            &kc.issuer,
            &kc.sub,
            &kc.subject_kind,
        )
        .await?;
        let aud = kc
            .aud
            .clone()
            .unwrap_or_else(|| Value::String("workstream-api".to_string()));
        let azp = kc.azp.clone().unwrap_or_else(|| client_id.clone());
        let scope = if kc.scopes.is_empty() {
            "openid workstream:access".to_string()
        } else {
            kc.scopes.join(" ")
        };
        let ttl = (kc.exp - kc.iat).clamp(30, state.config.token_ttl_seconds);
        let claims = FlowAccessTokenClaims {
            iss: state.config.issuer_url.clone(),
            sub: subject.wire_id(),
            subject_kind: subject.subject_type.clone(),
            aud,
            jti: format_id("tok", new_uuid()),
            azp,
            typ: "Bearer".to_string(),
            scope: scope.clone(),
            email: kc.email,
            email_verified: Some(kc.email_verified),
            name: kc.name,
            space_id: None,
            delegation_id: None,
            act: None,
            iat: now,
            exp: now + ttl,
        };
        let flow_jwt = sign_flow_jwt(&state.signing_key, &claims)?;
        if let Some(obj) = kc_resp.as_object_mut() {
            obj.insert("access_token".into(), Value::String(flow_jwt));
            obj.insert("token_type".into(), Value::String("Bearer".into()));
            obj.insert("expires_in".into(), Value::Number(ttl.into()));
            obj.insert("scope".into(), Value::String(scope));
            obj.insert("subject_id".into(), Value::String(subject.wire_id()));
        }
        return Ok((StatusCode::OK, Json(kc_resp)).into_response());
    }

    let audience = body
        .audience
        .clone()
        .ok_or_else(|| AppError::BadRequest("audience is required".into()))?;
    if !state.config.allowed_audiences.contains(&audience) {
        return Err(AppError::BadRequest("requested audience is not allowed".into()));
    }

    match body.grant_type.as_str() {
        "urn:ietf:params:oauth:grant-type:token-exchange" => {
            let raw_token = body
                .subject_token
                .as_deref()
                .ok_or_else(|| AppError::BadRequest("subject_token is required".into()))?;
            let (alg, kid) = peek_jwt_alg_and_kid(raw_token)?;
            if alg == "EdDSA" {
                // Confidential client RFC 8693 exchange of a Flow-issued EdDSA access token
                // (e.g., workstream-mcp exchanging an MCP user token for a short-lived API token).
                let basic_auth = headers
                    .get(axum::http::header::AUTHORIZATION)
                    .and_then(|v| v.to_str().ok())
                    .ok_or_else(|| {
                        AppError::Unauthorized("Basic client authentication required for Flow token exchange".into())
                    })?;
                let verified_client_id = state.keycloak.verify_confidential_client(basic_auth).await?;

                let key_row = sqlx::query(
                    "SELECT public_jwk FROM signing_keys WHERE kid = $1 AND status IN ('active', 'verify_only')",
                )
                .bind(&kid)
                .fetch_optional(&state.pool)
                .await?
                .ok_or_else(|| AppError::Unauthorized("unknown Flow signing key".into()))?;
                let public_jwk: Value = key_row.try_get("public_jwk")?;

                let subject_claims =
                    verify_flow_jwt(raw_token, &state.config.issuer_url, &public_jwk)?;
                let aud_matches = match &subject_claims.aud {
                    Value::String(s) => s == &verified_client_id,
                    Value::Array(arr) => arr
                        .iter()
                        .any(|v| v.as_str() == Some(verified_client_id.as_str())),
                    _ => false,
                };
                if !aud_matches {
                    return Err(AppError::Forbidden(
                        "subject_token audience does not authorize this client".into(),
                    ));
                }

                let subject_uuid = parse_id("sub", &subject_claims.sub)?;
                let canonical = store::resolve_canonical_subject(&state.pool, subject_uuid).await?;
                if canonical.status != "active" {
                    return Err(AppError::Forbidden("subject is not active".into()));
                }

                let subject_scopes: HashSet<&str> =
                    subject_claims.scope.split_whitespace().collect();
                let granted_scope = match body.scope.as_deref() {
                    Some(req_scope) if !req_scope.trim().is_empty() => {
                        let req: Vec<&str> = req_scope.split_whitespace().collect();
                        if !req.iter().all(|s| subject_scopes.contains(s)) {
                            return Err(AppError::Forbidden(
                                "requested scope exceeds subject_token scope".into(),
                            ));
                        }
                        req.join(" ")
                    }
                    _ => subject_claims.scope.clone(),
                };

                let exchanged_exp = (now + 120).min(subject_claims.exp);
                if exchanged_exp <= now {
                    return Err(AppError::Unauthorized("subject_token has expired".into()));
                }
                let ttl = exchanged_exp - now;

                let claims = FlowAccessTokenClaims {
                    iss: state.config.issuer_url.clone(),
                    sub: canonical.wire_id(),
                    subject_kind: canonical.subject_type.clone(),
                    aud: Value::String(audience),
                    jti: format_id("tok", new_uuid()),
                    azp: verified_client_id,
                    typ: "Bearer".to_string(),
                    scope: granted_scope.clone(),
                    email: subject_claims.email,
                    email_verified: subject_claims.email_verified,
                    name: subject_claims.name,
                    space_id: subject_claims.space_id,
                    delegation_id: subject_claims.delegation_id,
                    act: subject_claims.act,
                    iat: now,
                    exp: exchanged_exp,
                };
                let jwt = sign_flow_jwt(&state.signing_key, &claims)?;
                return Ok(Json(TokenExchangeResponse {
                    access_token: jwt,
                    issued_token_type: ACCESS_TOKEN_TYPE,
                    token_type: "Bearer",
                    expires_in: ttl,
                    scope: granted_scope,
                    subject_id: canonical.wire_id(),
                })
                .into_response());
            }

            let kc = state.keycloak.verify(raw_token).await?;
            let (subject, _) = store::resolve_or_create_keycloak_subject(
                &state.pool,
                &kc.issuer,
                &kc.sub,
                &kc.subject_kind,
            )
            .await?;
            let scope = body
                .scope
                .filter(|s| !s.trim().is_empty())
                .unwrap_or_else(|| {
                    if kc.scopes.is_empty() {
                        "workstream:access".to_string()
                    } else {
                        kc.scopes.join(" ")
                    }
                });
            let claims = FlowAccessTokenClaims {
                iss: state.config.issuer_url.clone(),
                sub: subject.wire_id(),
                subject_kind: subject.subject_type.clone(),
                aud: Value::String(audience),
                jti: format_id("tok", new_uuid()),
                azp: client_id,
                typ: "Bearer".to_string(),
                scope: scope.clone(),
                email: kc.email,
                email_verified: Some(kc.email_verified),
                name: kc.name,
                space_id: None,
                delegation_id: None,
                act: None,
                iat: now,
                exp,
            };
            let jwt = sign_flow_jwt(&state.signing_key, &claims)?;
            Ok(Json(TokenExchangeResponse {
                access_token: jwt,
                issued_token_type: ACCESS_TOKEN_TYPE,
                token_type: "Bearer",
                expires_in: state.config.token_ttl_seconds,
                scope,
                subject_id: subject.wire_id(),
            })
            .into_response())
        }
        "urn:ietf:params:oauth:grant-type:jwt-bearer" => {
            let assertion = body
                .client_assertion
                .as_deref()
                .ok_or_else(|| AppError::BadRequest("client_assertion is required".into()))?;
            let kid = parse_unverified_assertion_header(assertion)?;
            let key_row = sqlx::query(
                "SELECT k.subject_id, k.public_jwk, k.status, b.proof_status \
                 FROM subject_public_keys k \
                 JOIN identity_bindings b ON b.id = k.binding_id \
                 WHERE k.kid = $1",
            )
            .bind(&kid)
            .fetch_optional(&state.pool)
            .await?
            .ok_or_else(|| AppError::Unauthorized("unknown local signing key".into()))?;

            let key_status: String = key_row.try_get("status")?;
            let binding_status: String = key_row.try_get("proof_status")?;
            if key_status != "active" || binding_status != "verified" {
                return Err(AppError::Unauthorized("local key binding is revoked".into()));
            }
            let raw_subject_id: Uuid = key_row.try_get("subject_id")?;
            let public_jwk: Value = key_row.try_get("public_jwk")?;
            let asserting_subject = store::resolve_canonical_subject(&state.pool, raw_subject_id).await?;
            if asserting_subject.status != "active" {
                return Err(AppError::Forbidden("subject is not active".into()));
            }

            let expected_aud = format!("{}/v1/tokens/exchange", state.config.issuer_url);
            let verified = verify_ed25519_assertion(
                assertion,
                &expected_aud,
                &asserting_subject.wire_id(),
                &public_jwk,
            )?;
            let replay_exp = DateTime::from_timestamp(verified.exp + 60, 0).unwrap_or_else(Utc::now);
            store::record_assertion_jti(&state.pool, &verified.jti, replay_exp).await?;

            // Optional RFC 8693 delegation path (human/space -> agent).
            if let Some(ref raw_del_id) = body.delegation_id {
                let del_id = parse_id("del", raw_del_id)?;
                let del_row = sqlx::query(
                    "SELECT from_subject_id, to_subject_id, space_id, audience, scopes, status, expires_at \
                     FROM delegations WHERE id = $1",
                )
                .bind(del_id)
                .fetch_optional(&state.pool)
                .await?
                .ok_or_else(|| AppError::Forbidden("delegation not found".into()))?;

                let del_status: String = del_row.try_get("status")?;
                let del_to: Uuid = del_row.try_get("to_subject_id")?;
                let del_from: Uuid = del_row.try_get("from_subject_id")?;
                let del_space: Option<Uuid> = del_row.try_get("space_id")?;
                let del_aud: String = del_row.try_get("audience")?;
                let del_scopes: Vec<String> = del_row.try_get("scopes")?;
                let del_exp: Option<DateTime<Utc>> = del_row.try_get("expires_at")?;

                if del_status != "active" || del_to != asserting_subject.id || del_aud != audience {
                    return Err(AppError::Forbidden("delegation is inactive or mismatched".into()));
                }
                if let Some(expires) = del_exp {
                    if expires <= Utc::now() {
                        return Err(AppError::Forbidden("delegation has expired".into()));
                    }
                }
                let accountable = store::resolve_canonical_subject(&state.pool, del_from).await?;
                if accountable.status != "active" {
                    return Err(AppError::Forbidden("accountable subject is not active".into()));
                }

                let allowed_set: HashSet<&str> = del_scopes.iter().map(String::as_str).collect();
                let granted_scopes: Vec<String> = match body.scope.as_deref() {
                    Some(req_scope) if !req_scope.trim().is_empty() => {
                        let req: Vec<String> =
                            req_scope.split_whitespace().map(ToString::to_string).collect();
                        if !req.iter().all(|s| allowed_set.contains(s.as_str())) {
                            return Err(AppError::Forbidden(
                                "requested scope exceeds delegation scope".into(),
                            ));
                        }
                        req
                    }
                    _ => del_scopes,
                };
                let scope_str = granted_scopes.join(" ");
                let claims = FlowAccessTokenClaims {
                    iss: state.config.issuer_url.clone(),
                    sub: accountable.wire_id(),
                    subject_kind: accountable.subject_type.clone(),
                    aud: Value::String(audience),
                    jti: format_id("tok", new_uuid()),
                    azp: client_id,
                    typ: "Bearer".to_string(),
                    scope: scope_str.clone(),
                    email: None,
                    email_verified: None,
                    name: None,
                    space_id: del_space.map(|s| format_id("sub", s)),
                    delegation_id: Some(format_id("del", del_id)),
                    act: Some(ActorClaim {
                        sub: asserting_subject.wire_id(),
                        subject_kind: asserting_subject.subject_type.clone(),
                    }),
                    iat: now,
                    exp,
                };
                let jwt = sign_flow_jwt(&state.signing_key, &claims)?;
                return Ok(Json(TokenExchangeResponse {
                    access_token: jwt,
                    issued_token_type: ACCESS_TOKEN_TYPE,
                    token_type: "Bearer",
                    expires_in: state.config.token_ttl_seconds,
                    scope: scope_str,
                    subject_id: accountable.wire_id(),
                })
                .into_response());
            }

            // Direct local-key subject token (no delegation).
            let scope = body
                .scope
                .filter(|s| !s.trim().is_empty())
                .unwrap_or_else(|| "workstream:access".to_string());
            let claims = FlowAccessTokenClaims {
                iss: state.config.issuer_url.clone(),
                sub: asserting_subject.wire_id(),
                subject_kind: asserting_subject.subject_type.clone(),
                aud: Value::String(audience),
                jti: format_id("tok", new_uuid()),
                azp: client_id,
                typ: "Bearer".to_string(),
                scope: scope.clone(),
                email: None,
                email_verified: None,
                name: None,
                space_id: None,
                delegation_id: None,
                act: None,
                iat: now,
                exp,
            };
            let jwt = sign_flow_jwt(&state.signing_key, &claims)?;
            Ok(Json(TokenExchangeResponse {
                access_token: jwt,
                issued_token_type: ACCESS_TOKEN_TYPE,
                token_type: "Bearer",
                expires_in: state.config.token_ttl_seconds,
                scope,
                subject_id: asserting_subject.wire_id(),
            })
            .into_response())
        }
        _ => Err(AppError::BadRequest("unsupported grant_type".into())),
    }
}
