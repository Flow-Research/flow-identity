//! Idempotently seed existing Keycloak users into flow_identity_issuer and emit
//! the exact `(keycloak_sub -> portable_subject_id)` mapping JSON needed to
//! migrate downstream Workstream `actor_identity_links` in place without
//! losing any contributor's `actor_profile_id`, roles, tasks, or contributions.

use std::io::{self, Read};
use std::time::Duration;

use serde::{Deserialize, Serialize};
use sqlx::postgres::PgPoolOptions;

use flow_identity_issuer::config::Config;
use flow_identity_issuer::store::resolve_or_create_keycloak_subject;

#[derive(Deserialize)]
struct SeedUser {
    keycloak_sub: String,
    #[serde(default = "default_kind")]
    subject_kind: String,
}

fn default_kind() -> String {
    "human".to_string()
}

#[derive(Serialize)]
struct SeedMapping {
    old_issuer: String,
    old_subject: String,
    new_issuer: String,
    new_subject: String,
    created: bool,
}

#[tokio::main]
async fn main() -> Result<(), Box<dyn std::error::Error>> {
    let config = Config::from_env()?;
    let mut input = String::new();
    io::stdin().read_to_string(&mut input)?;
    let users: Vec<SeedUser> = serde_json::from_str(&input)?;

    let pool = PgPoolOptions::new()
        .max_connections(4)
        .acquire_timeout(Duration::from_secs(5))
        .connect(&config.database_url)
        .await?;
    sqlx::migrate!("./migrations").run(&pool).await?;

    let mut mappings = Vec::with_capacity(users.len());
    for user in users {
        let (subject, created) = resolve_or_create_keycloak_subject(
            &pool,
            &config.keycloak_issuer,
            &user.keycloak_sub,
            &user.subject_kind,
        )
        .await?;
        mappings.push(SeedMapping {
            old_issuer: config.keycloak_issuer.clone(),
            old_subject: user.keycloak_sub,
            new_issuer: config.issuer_url.clone(),
            new_subject: subject.wire_id(),
            created,
        });
    }

    println!("{}", serde_json::to_string_pretty(&mappings)?);
    Ok(())
}
