use std::sync::Arc;
use std::time::Duration;

use axum::http::StatusCode;
use sqlx::postgres::PgPoolOptions;
use tower_http::limit::RequestBodyLimitLayer;
use tower_http::timeout::TimeoutLayer;
use tower_http::trace::TraceLayer;
use tracing_subscriber::EnvFilter;

use flow_identity_issuer::config::Config;
use flow_identity_issuer::crypto::keycloak::KeycloakVerifier;
use flow_identity_issuer::crypto::keys::ensure_active_signing_key;
use flow_identity_issuer::http::{router, AppState};

#[tokio::main]
async fn main() -> Result<(), Box<dyn std::error::Error>> {
    tracing_subscriber::fmt()
        .with_env_filter(EnvFilter::try_from_default_env().unwrap_or_else(|_| EnvFilter::new("info")))
        .json()
        .init();

    let config = Config::from_env()?;
    let pool = PgPoolOptions::new()
        .max_connections(16)
        .acquire_timeout(Duration::from_secs(5))
        .connect(&config.database_url)
        .await?;

    sqlx::migrate!("./migrations").run(&pool).await?;

    let signing_key = ensure_active_signing_key(&pool, &config.kek_bytes, &config.kek_id).await?;
    let keycloak = KeycloakVerifier::new(
        config.keycloak_issuer.clone(),
        config.keycloak_jwks_url.clone(),
        config.keycloak_ca_cert_file.as_deref(),
    )?;

    let addr = config.listen_addr;
    let state = Arc::new(AppState {
        config,
        pool,
        signing_key,
        keycloak,
    });

    let app = router(state)
        .layer(RequestBodyLimitLayer::new(64 * 1024))
        .layer(TimeoutLayer::with_status_code(
            StatusCode::REQUEST_TIMEOUT,
            Duration::from_secs(15),
        ))
        .layer(TraceLayer::new_for_http());

    tracing::info!(%addr, "starting Flow Identity Issuer");
    let listener = tokio::net::TcpListener::bind(addr).await?;
    axum::serve(listener, app)
        .with_graceful_shutdown(shutdown_signal())
        .await?;
    Ok(())
}

async fn shutdown_signal() {
    let _ = tokio::signal::ctrl_c().await;
    tracing::info!("shutdown signal received");
}
