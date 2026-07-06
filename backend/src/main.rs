use std::{env, sync::Arc};

use rulescan_backend::{api::AppState, config::AppConfig, db::Database, rules::RuleSet};
use tracing_subscriber::EnvFilter;

#[tokio::main]
async fn main() -> anyhow::Result<()> {
    tracing_subscriber::fmt()
        .with_env_filter(
            EnvFilter::try_from_default_env()
                .unwrap_or_else(|_| "info,tower_http=info,sqlx::postgres::notice=warn".into()),
        )
        .init();

    let args = env::args().skip(1).collect::<Vec<_>>();
    let config = AppConfig::from_env();
    let rules = Arc::new(RuleSet::load(&config.rules_path)?);

    if config.credential_key.is_none() {
        tracing::warn!(
            "RULESCAN_CREDENTIAL_KEY is not set: custom_headers/login_config (cookies, \
             bearer tokens, login passwords) will be stored in plaintext. Set it before \
             running authenticated scans against real customer targets."
        );
    }

    if args.first().is_some_and(|arg| arg == "scan") {
        return rulescan_backend::cli::run_cli(&args[1..], config, rules).await;
    }

    let db = if let Some(database_url) = config.database_url.as_deref() {
        let database = Database::connect(database_url).await?;
        database.migrate().await?;
        Some(database)
    } else {
        None
    };
    let bind_addr = config.bind_addr.clone();
    let app = rulescan_backend::api::router(AppState::new(config, rules, db));
    let listener = tokio::net::TcpListener::bind(&bind_addr).await?;

    tracing::info!(bind_addr = %bind_addr, "RuleScan Rust backend started");
    axum::serve(listener, app).await?;
    Ok(())
}
