//! Shared tracing-init for both the `backend` and `worker` binaries, so
//! production log format (structured JSON vs. human-readable text) is
//! configured identically in one place instead of duplicated per binary.

use tracing_subscriber::EnvFilter;

/// `RULESCAN_LOG_FORMAT=json` emits one JSON object per line (log
/// aggregators/`jq` friendly); anything else (including unset) keeps the
/// existing human-readable format for local development.
pub fn init(default_filter: &str) {
    let filter =
        EnvFilter::try_from_default_env().unwrap_or_else(|_| default_filter.into());
    let json = std::env::var("RULESCAN_LOG_FORMAT")
        .map(|v| v.eq_ignore_ascii_case("json"))
        .unwrap_or(false);

    if json {
        tracing_subscriber::fmt()
            .with_env_filter(filter)
            .json()
            .init();
    } else {
        tracing_subscriber::fmt().with_env_filter(filter).init();
    }
}
