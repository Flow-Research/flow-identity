use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use sqlx::{PgPool, Postgres, Row, Transaction};
use uuid::Uuid;

use crate::error::AppError;
use crate::ids::{format_id, new_uuid};

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PortableSubject {
    pub id: Uuid,
    pub subject_type: String,
    pub status: String,
    pub merged_into_id: Option<Uuid>,
    pub created_at: DateTime<Utc>,
}

impl PortableSubject {
    pub fn wire_id(&self) -> String {
        format_id("sub", self.id)
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct BindingRecord {
    pub id: Uuid,
    pub subject_id: Uuid,
    pub provider: String,
    pub provider_issuer: String,
    pub external_subject: String,
    pub proof_status: String,
    pub metadata_json: Value,
    pub created_at: DateTime<Utc>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DelegationRecord {
    pub id: Uuid,
    pub from_subject_id: Uuid,
    pub to_subject_id: Uuid,
    pub space_id: Option<Uuid>,
    pub audience: String,
    pub scopes: Vec<String>,
    pub status: String,
    pub expires_at: Option<DateTime<Utc>>,
    pub created_at: DateTime<Utc>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AttestationRecord {
    pub id: Uuid,
    pub issuer_subject_id: Uuid,
    pub subject_id: Uuid,
    pub attestation_type: String,
    pub claims_json: Value,
    pub status: String,
    pub issued_at: DateTime<Utc>,
}

pub async fn append_audit(
    tx: &mut Transaction<'_, Postgres>,
    event_type: &str,
    actor_subject_id: Option<Uuid>,
    target_subject_id: Option<Uuid>,
    resource_id: Option<&str>,
    details: Value,
) -> Result<(), AppError> {
    sqlx::query(
        "INSERT INTO identity_audit_events (id, event_type, actor_subject_id, target_subject_id, resource_id, details_json) \
         VALUES ($1, $2, $3, $4, $5, $6)",
    )
    .bind(new_uuid())
    .bind(event_type)
    .bind(actor_subject_id)
    .bind(target_subject_id)
    .bind(resource_id)
    .bind(details)
    .execute(&mut **tx)
    .await?;
    Ok(())
}

/// Follow merged_into_id hops (bounded to 8 hops) to return the active canonical subject.
pub async fn resolve_canonical_subject(pool: &PgPool, mut subject_id: Uuid) -> Result<PortableSubject, AppError> {
    for _ in 0..8 {
        let row = sqlx::query(
            "SELECT id, subject_type, status, merged_into_id, created_at FROM portable_subjects WHERE id = $1",
        )
        .bind(subject_id)
        .fetch_optional(pool)
        .await?
        .ok_or_else(|| AppError::NotFound("portable subject not found".into()))?;
        let subject = PortableSubject {
            id: row.try_get("id")?,
            subject_type: row.try_get("subject_type")?,
            status: row.try_get("status")?,
            merged_into_id: row.try_get("merged_into_id")?,
            created_at: row.try_get("created_at")?,
        };
        if subject.status == "merged" {
            if let Some(next_id) = subject.merged_into_id {
                subject_id = next_id;
                continue;
            }
        }
        return Ok(subject);
    }
    Err(AppError::Internal("subject merge chain exceeded maximum depth".into()))
}

/// Idempotently resolve or create a PortableSubject for a verified Keycloak user.
pub async fn resolve_or_create_keycloak_subject(
    pool: &PgPool,
    keycloak_issuer: &str,
    keycloak_sub: &str,
    subject_kind: &str,
) -> Result<(PortableSubject, bool), AppError> {
    if let Some(row) = sqlx::query(
        "SELECT subject_id FROM identity_bindings \
         WHERE provider = 'keycloak' AND provider_issuer = $1 AND external_subject = $2 AND proof_status = 'verified'",
    )
    .bind(keycloak_issuer)
    .bind(keycloak_sub)
    .fetch_optional(pool)
    .await?
    {
        let subject_id: Uuid = row.try_get("subject_id")?;
        let subject = resolve_canonical_subject(pool, subject_id).await?;
        if subject.status != "active" {
            return Err(AppError::Forbidden("subject is not active".into()));
        }
        return Ok((subject, false));
    }

    let kind = match subject_kind {
        "agent" => "agent",
        "space" => "space",
        _ => "human",
    };

    let mut tx = pool.begin().await?;
    // Re-check inside transaction for concurrency safety.
    if let Some(row) = sqlx::query(
        "SELECT subject_id FROM identity_bindings \
         WHERE provider = 'keycloak' AND provider_issuer = $1 AND external_subject = $2 AND proof_status = 'verified'",
    )
    .bind(keycloak_issuer)
    .bind(keycloak_sub)
    .fetch_optional(&mut *tx)
    .await?
    {
        tx.commit().await?;
        let subject_id: Uuid = row.try_get("subject_id")?;
        let subject = resolve_canonical_subject(pool, subject_id).await?;
        return Ok((subject, false));
    }

    let subject_id = new_uuid();
    let binding_id = new_uuid();
    let now = Utc::now();

    sqlx::query(
        "INSERT INTO portable_subjects (id, subject_type, status, created_at, updated_at) \
         VALUES ($1, $2, 'active', $3, $3)",
    )
    .bind(subject_id)
    .bind(kind)
    .bind(now)
    .execute(&mut *tx)
    .await?;

    sqlx::query(
        "INSERT INTO identity_bindings (id, subject_id, provider, provider_issuer, external_subject, proof_status, metadata_json, verified_at, created_at) \
         VALUES ($1, $2, 'keycloak', $3, $4, 'verified', '{}'::jsonb, $5, $5)",
    )
    .bind(binding_id)
    .bind(subject_id)
    .bind(keycloak_issuer)
    .bind(keycloak_sub)
    .bind(now)
    .execute(&mut *tx)
    .await?;

    let wire_sub = format_id("sub", subject_id);
    append_audit(
        &mut tx,
        "subject.created",
        Some(subject_id),
        Some(subject_id),
        Some(&wire_sub),
        json!({"provider": "keycloak", "subject_type": kind}),
    )
    .await?;

    tx.commit().await?;

    Ok((
        PortableSubject {
            id: subject_id,
            subject_type: kind.to_string(),
            status: "active".to_string(),
            merged_into_id: None,
            created_at: now,
        },
        true,
    ))
}

pub async fn create_non_human_subject(
    pool: &PgPool,
    creator_subject_id: Uuid,
    subject_type: &str,
) -> Result<PortableSubject, AppError> {
    if subject_type != "agent" && subject_type != "space" {
        return Err(AppError::BadRequest(
            "only 'agent' or 'space' subjects may be created directly".into(),
        ));
    }
    let subject_id = new_uuid();
    let now = Utc::now();
    let mut tx = pool.begin().await?;
    sqlx::query(
        "INSERT INTO portable_subjects (id, subject_type, status, created_at, updated_at) \
         VALUES ($1, $2, 'active', $3, $3)",
    )
    .bind(subject_id)
    .bind(subject_type)
    .bind(now)
    .execute(&mut *tx)
    .await?;
    let wire_sub = format_id("sub", subject_id);
    append_audit(
        &mut tx,
        "subject.created",
        Some(creator_subject_id),
        Some(subject_id),
        Some(&wire_sub),
        json!({"subject_type": subject_type}),
    )
    .await?;
    tx.commit().await?;
    Ok(PortableSubject {
        id: subject_id,
        subject_type: subject_type.to_string(),
        status: "active".to_string(),
        merged_into_id: None,
        created_at: now,
    })
}

pub async fn register_local_key_binding(
    pool: &PgPool,
    actor_subject_id: Uuid,
    target_subject_id: Uuid,
    issuer_url: &str,
    public_jwk: Value,
    label: Option<&str>,
) -> Result<(Uuid, String), AppError> {
    let binding_id = new_uuid();
    let kid = format_id("key", new_uuid());
    let now = Utc::now();
    let mut jwk = public_jwk;
    if let Some(obj) = jwk.as_object_mut() {
        obj.insert("kid".into(), Value::String(kid.clone()));
        obj.insert("alg".into(), Value::String("EdDSA".into()));
        obj.insert("use".into(), Value::String("sig".into()));
    }
    let metadata = json!({"label": label.unwrap_or("local-passport")});

    let mut tx = pool.begin().await?;
    sqlx::query(
        "INSERT INTO identity_bindings (id, subject_id, provider, provider_issuer, external_subject, proof_status, metadata_json, verified_at, created_at) \
         VALUES ($1, $2, 'local-key', $3, $4, 'verified', $5, $6, $6)",
    )
    .bind(binding_id)
    .bind(target_subject_id)
    .bind(issuer_url)
    .bind(&kid)
    .bind(&metadata)
    .bind(now)
    .execute(&mut *tx)
    .await?;

    sqlx::query(
        "INSERT INTO subject_public_keys (kid, subject_id, binding_id, alg, public_jwk, status, created_at) \
         VALUES ($1, $2, $3, 'EdDSA', $4, 'active', $5)",
    )
    .bind(&kid)
    .bind(target_subject_id)
    .bind(binding_id)
    .bind(&jwk)
    .bind(now)
    .execute(&mut *tx)
    .await?;

    append_audit(
        &mut tx,
        "binding.local_key_registered",
        Some(actor_subject_id),
        Some(target_subject_id),
        Some(&kid),
        json!({"binding_id": format_id("bnd", binding_id), "label": label}),
    )
    .await?;
    tx.commit().await?;
    Ok((binding_id, kid))
}

pub async fn revoke_binding(
    pool: &PgPool,
    actor_subject_id: Uuid,
    binding_id: Uuid,
) -> Result<(), AppError> {
    let mut tx = pool.begin().await?;
    let row = sqlx::query("SELECT subject_id, proof_status FROM identity_bindings WHERE id = $1 FOR UPDATE")
        .bind(binding_id)
        .fetch_optional(&mut *tx)
        .await?
        .ok_or_else(|| AppError::NotFound("binding not found".into()))?;
    let subject_id: Uuid = row.try_get("subject_id")?;
    if subject_id != actor_subject_id {
        return Err(AppError::Forbidden("cannot revoke another subject's binding".into()));
    }
    sqlx::query("UPDATE identity_bindings SET proof_status = 'revoked', revoked_at = NOW() WHERE id = $1")
        .bind(binding_id)
        .execute(&mut *tx)
        .await?;
    sqlx::query("UPDATE subject_public_keys SET status = 'revoked', revoked_at = NOW() WHERE binding_id = $1")
        .bind(binding_id)
        .execute(&mut *tx)
        .await?;
    let wire_id = format_id("bnd", binding_id);
    append_audit(
        &mut tx,
        "binding.revoked",
        Some(actor_subject_id),
        Some(subject_id),
        Some(&wire_id),
        json!({}),
    )
    .await?;
    tx.commit().await?;
    Ok(())
}

pub async fn create_delegation(
    pool: &PgPool,
    from_subject_id: Uuid,
    to_subject_id: Uuid,
    space_id: Option<Uuid>,
    audience: &str,
    scopes: &[String],
    expires_at: Option<DateTime<Utc>>,
) -> Result<DelegationRecord, AppError> {
    if from_subject_id == to_subject_id {
        return Err(AppError::BadRequest("cannot delegate to self".into()));
    }
    if scopes.is_empty() {
        return Err(AppError::BadRequest("delegation requires at least one scope".into()));
    }
    let to_subject = resolve_canonical_subject(pool, to_subject_id).await?;
    if to_subject.status != "active" {
        return Err(AppError::BadRequest("delegate subject is not active".into()));
    }
    let delegation_id = new_uuid();
    let now = Utc::now();
    let mut tx = pool.begin().await?;
    sqlx::query(
        "INSERT INTO delegations (id, from_subject_id, to_subject_id, space_id, audience, scopes, status, expires_at, created_at) \
         VALUES ($1, $2, $3, $4, $5, $6, 'active', $7, $8)",
    )
    .bind(delegation_id)
    .bind(from_subject_id)
    .bind(to_subject.id)
    .bind(space_id)
    .bind(audience)
    .bind(scopes)
    .bind(expires_at)
    .bind(now)
    .execute(&mut *tx)
    .await?;

    let wire_id = format_id("del", delegation_id);
    append_audit(
        &mut tx,
        "delegation.created",
        Some(from_subject_id),
        Some(to_subject.id),
        Some(&wire_id),
        json!({"audience": audience, "scopes": scopes, "space_id": space_id.map(|s| format_id("sub", s))}),
    )
    .await?;
    tx.commit().await?;

    Ok(DelegationRecord {
        id: delegation_id,
        from_subject_id,
        to_subject_id: to_subject.id,
        space_id,
        audience: audience.to_string(),
        scopes: scopes.to_vec(),
        status: "active".to_string(),
        expires_at,
        created_at: now,
    })
}

pub async fn revoke_delegation(
    pool: &PgPool,
    actor_subject_id: Uuid,
    delegation_id: Uuid,
) -> Result<(), AppError> {
    let mut tx = pool.begin().await?;
    let row = sqlx::query(
        "SELECT from_subject_id, to_subject_id FROM delegations WHERE id = $1 FOR UPDATE",
    )
    .bind(delegation_id)
    .fetch_optional(&mut *tx)
    .await?
    .ok_or_else(|| AppError::NotFound("delegation not found".into()))?;
    let from_id: Uuid = row.try_get("from_subject_id")?;
    let to_id: Uuid = row.try_get("to_subject_id")?;
    if actor_subject_id != from_id && actor_subject_id != to_id {
        return Err(AppError::Forbidden("not authorized to revoke this delegation".into()));
    }
    sqlx::query(
        "UPDATE delegations SET status = 'revoked', revoked_at = NOW(), revoked_by_id = $2 WHERE id = $1",
    )
    .bind(delegation_id)
    .bind(actor_subject_id)
    .execute(&mut *tx)
    .await?;
    let wire_id = format_id("del", delegation_id);
    append_audit(
        &mut tx,
        "delegation.revoked",
        Some(actor_subject_id),
        Some(to_id),
        Some(&wire_id),
        json!({"from_subject_id": format_id("sub", from_id)}),
    )
    .await?;
    tx.commit().await?;
    Ok(())
}

pub async fn merge_subjects_dual_proof(
    pool: &PgPool,
    source_subject_id: Uuid,
    target_subject_id: Uuid,
    evidence: Value,
) -> Result<(), AppError> {
    if source_subject_id == target_subject_id {
        return Err(AppError::BadRequest("source and target subjects must differ".into()));
    }
    let mut tx = pool.begin().await?;
    let source = sqlx::query("SELECT status FROM portable_subjects WHERE id = $1 FOR UPDATE")
        .bind(source_subject_id)
        .fetch_optional(&mut *tx)
        .await?
        .ok_or_else(|| AppError::NotFound("source subject not found".into()))?;
    let target = sqlx::query("SELECT status FROM portable_subjects WHERE id = $1 FOR UPDATE")
        .bind(target_subject_id)
        .fetch_optional(&mut *tx)
        .await?
        .ok_or_else(|| AppError::NotFound("target subject not found".into()))?;
    let source_status: String = source.try_get("status")?;
    let target_status: String = target.try_get("status")?;
    if source_status != "active" || target_status != "active" {
        return Err(AppError::Conflict("both subjects must be active to merge".into()));
    }

    sqlx::query(
        "UPDATE portable_subjects SET status = 'merged', merged_into_id = $2, updated_at = NOW() WHERE id = $1",
    )
    .bind(source_subject_id)
    .bind(target_subject_id)
    .execute(&mut *tx)
    .await?;

    sqlx::query(
        "UPDATE identity_bindings SET subject_id = $2 WHERE subject_id = $1 AND proof_status = 'verified'",
    )
    .bind(source_subject_id)
    .bind(target_subject_id)
    .execute(&mut *tx)
    .await?;

    sqlx::query("UPDATE subject_public_keys SET subject_id = $2 WHERE subject_id = $1 AND status = 'active'")
        .bind(source_subject_id)
        .bind(target_subject_id)
        .execute(&mut *tx)
        .await?;

    sqlx::query(
        "INSERT INTO subject_merges (id, source_subject_id, target_subject_id, merge_reason, proof_evidence) \
         VALUES ($1, $2, $3, 'dual_proof', $4)",
    )
    .bind(new_uuid())
    .bind(source_subject_id)
    .bind(target_subject_id)
    .bind(&evidence)
    .execute(&mut *tx)
    .await?;

    let wire_target = format_id("sub", target_subject_id);
    append_audit(
        &mut tx,
        "subject.merged",
        Some(target_subject_id),
        Some(source_subject_id),
        Some(&wire_target),
        evidence,
    )
    .await?;
    tx.commit().await?;
    Ok(())
}

pub async fn record_assertion_jti(
    pool: &PgPool,
    jti: &str,
    expires_at: DateTime<Utc>,
) -> Result<(), AppError> {
    let inserted = sqlx::query(
        "INSERT INTO assertion_replay_cache (jti, expires_at) VALUES ($1, $2) ON CONFLICT DO NOTHING",
    )
    .bind(jti)
    .bind(expires_at)
    .execute(pool)
    .await?;
    if inserted.rows_affected() == 0 {
        return Err(AppError::Unauthorized("replayed assertion jti".into()));
    }
    Ok(())
}

pub async fn create_attestation(
    pool: &PgPool,
    issuer_subject_id: Uuid,
    subject_id: Uuid,
    attestation_type: &str,
    claims_json: Value,
) -> Result<AttestationRecord, AppError> {
    let id = new_uuid();
    let now = Utc::now();
    let mut tx = pool.begin().await?;
    sqlx::query(
        "INSERT INTO credential_attestations (id, issuer_subject_id, subject_id, attestation_type, claims_json, status, issued_at) \
         VALUES ($1, $2, $3, $4, $5, 'active', $6)",
    )
    .bind(id)
    .bind(issuer_subject_id)
    .bind(subject_id)
    .bind(attestation_type)
    .bind(&claims_json)
    .bind(now)
    .execute(&mut *tx)
    .await?;
    let wire_id = format_id("att", id);
    append_audit(
        &mut tx,
        "attestation.issued",
        Some(issuer_subject_id),
        Some(subject_id),
        Some(&wire_id),
        json!({"type": attestation_type}),
    )
    .await?;
    tx.commit().await?;
    Ok(AttestationRecord {
        id,
        issuer_subject_id,
        subject_id,
        attestation_type: attestation_type.to_string(),
        claims_json,
        status: "active".to_string(),
        issued_at: now,
    })
}
