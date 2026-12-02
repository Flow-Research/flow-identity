use aes_gcm::aead::{Aead, KeyInit};
use aes_gcm::{Aes256Gcm, Nonce};
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use base64::Engine;
use ed25519_dalek::SigningKey;
use rand::rngs::OsRng;
use rand::RngCore;
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use sqlx::{PgPool, Row};
use zeroize::Zeroize;

use crate::error::AppError;
use crate::ids::{format_id, new_uuid};

#[derive(Clone)]
pub struct ActiveSigningKey {
    pub kid: String,
    pub signing_key: SigningKey,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct JwksDocument {
    pub keys: Vec<Value>,
}

pub fn encrypt_seed(kek: &[u8; 32], seed: &[u8; 32]) -> Result<(Vec<u8>, Vec<u8>), AppError> {
    let cipher = Aes256Gcm::new_from_slice(kek)
        .map_err(|e| AppError::Internal(format!("cipher init failed: {e}")))?;
    let mut nonce_bytes = [0u8; 12];
    OsRng.fill_bytes(&mut nonce_bytes);
    let nonce = Nonce::from_slice(&nonce_bytes);
    let ciphertext = cipher
        .encrypt(nonce, seed.as_ref())
        .map_err(|e| AppError::Internal(format!("key encryption failed: {e}")))?;
    Ok((ciphertext, nonce_bytes.to_vec()))
}

pub fn decrypt_seed(kek: &[u8; 32], ciphertext: &[u8], nonce_bytes: &[u8]) -> Result<[u8; 32], AppError> {
    if nonce_bytes.len() != 12 {
        return Err(AppError::Internal("invalid signing key nonce length".into()));
    }
    let cipher = Aes256Gcm::new_from_slice(kek)
        .map_err(|e| AppError::Internal(format!("cipher init failed: {e}")))?;
    let nonce = Nonce::from_slice(nonce_bytes);
    let mut plaintext = cipher
        .decrypt(nonce, ciphertext)
        .map_err(|_| AppError::Internal("signing key decryption failed".into()))?;
    let result: [u8; 32] = plaintext
        .as_slice()
        .try_into()
        .map_err(|_| AppError::Internal("invalid decrypted Ed25519 seed length".into()))?;
    plaintext.zeroize();
    Ok(result)
}

pub fn ed25519_public_jwk(kid: &str, signing_key: &SigningKey) -> Value {
    let x = URL_SAFE_NO_PAD.encode(signing_key.verifying_key().as_bytes());
    json!({
        "kty": "OKP",
        "crv": "Ed25519",
        "use": "sig",
        "alg": "EdDSA",
        "kid": kid,
        "x": x,
    })
}

pub async fn ensure_active_signing_key(
    pool: &PgPool,
    kek: &[u8; 32],
    kek_id: &str,
) -> Result<ActiveSigningKey, AppError> {
    if let Some(row) = sqlx::query(
        "SELECT kid, encrypted_private_key, encryption_nonce FROM signing_keys WHERE alg = 'EdDSA' AND status = 'active' LIMIT 1",
    )
    .fetch_optional(pool)
    .await?
    {
        let kid: String = row.try_get("kid")?;
        let encrypted: Vec<u8> = row.try_get("encrypted_private_key")?;
        let nonce: Vec<u8> = row.try_get("encryption_nonce")?;
        let mut seed = decrypt_seed(kek, &encrypted, &nonce)?;
        let signing_key = SigningKey::from_bytes(&seed);
        seed.zeroize();
        return Ok(ActiveSigningKey { kid, signing_key });
    }

    let kid = format_id("key", new_uuid());
    let mut seed = [0u8; 32];
    OsRng.fill_bytes(&mut seed);
    let signing_key = SigningKey::from_bytes(&seed);
    let jwk = ed25519_public_jwk(&kid, &signing_key);
    let (encrypted, nonce) = encrypt_seed(kek, &seed)?;
    seed.zeroize();

    let inserted = sqlx::query(
        "INSERT INTO signing_keys (kid, alg, public_jwk, encrypted_private_key, encryption_nonce, kek_id, status, activated_at) \
         VALUES ($1, 'EdDSA', $2, $3, $4, $5, 'active', NOW()) \
         ON CONFLICT DO NOTHING",
    )
    .bind(&kid)
    .bind(&jwk)
    .bind(&encrypted)
    .bind(&nonce)
    .bind(kek_id)
    .execute(pool)
    .await?;

    if inserted.rows_affected() == 1 {
        tracing::info!(kid = %kid, "bootstrapped initial active EdDSA signing key");
        return Ok(ActiveSigningKey { kid, signing_key });
    }

    // Another replica won the race; load its active key.
    let row = sqlx::query(
        "SELECT kid, encrypted_private_key, encryption_nonce FROM signing_keys WHERE alg = 'EdDSA' AND status = 'active' LIMIT 1",
    )
    .fetch_one(pool)
    .await?;
    let kid: String = row.try_get("kid")?;
    let encrypted: Vec<u8> = row.try_get("encrypted_private_key")?;
    let nonce: Vec<u8> = row.try_get("encryption_nonce")?;
    let mut seed = decrypt_seed(kek, &encrypted, &nonce)?;
    let signing_key = SigningKey::from_bytes(&seed);
    seed.zeroize();
    Ok(ActiveSigningKey { kid, signing_key })
}

pub async fn published_jwks(pool: &PgPool) -> Result<JwksDocument, AppError> {
    let rows = sqlx::query(
        "SELECT public_jwk FROM signing_keys WHERE status IN ('staged', 'active', 'retiring') ORDER BY created_at DESC",
    )
    .fetch_all(pool)
    .await?;
    let mut keys = Vec::with_capacity(rows.len());
    for row in rows {
        let jwk: Value = row.try_get("public_jwk")?;
        keys.push(jwk);
    }
    Ok(JwksDocument { keys })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn envelope_encryption_roundtrip_and_tamper_rejection() {
        let kek = [0x42u8; 32];
        let seed = [0x11u8; 32];
        let (mut ct, nonce) = encrypt_seed(&kek, &seed).unwrap();
        assert_eq!(decrypt_seed(&kek, &ct, &nonce).unwrap(), seed);
        ct[0] ^= 0xff;
        assert!(decrypt_seed(&kek, &ct, &nonce).is_err());
    }
}
