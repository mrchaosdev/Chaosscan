use std::env;

#[derive(Clone, Debug)]
pub struct AppConfig {
    pub bind_addr: String,
    pub database_url: Option<String>,
    pub redis_url: Option<String>,
    pub rules_path: String,
    pub max_pages_cap: usize,
    /// Maximum link-following depth from a scan's seed URLs. Seeds
    /// (the target itself plus sitemap/robots-discovered entry points) are
    /// depth 0; each followed link increments depth by one. This bounds
    /// crawl breadth independently of `max_pages_cap` so a site with deep
    /// paginated/calendar-style link chains can't consume the whole page
    /// budget on one narrow branch.
    pub max_crawl_depth: usize,
    pub timeout_secs: u64,
    pub max_body_bytes: usize,
    pub inline_scan_wait_secs: u64,
    pub worker_poll_secs: u64,
    pub worker_engines: Vec<String>,
    pub stale_job_secs: i64,
    pub queued_job_stale_secs: i64,
    pub max_scan_secs: u64,
    pub active_rule_timeout_secs: u64,
    pub zap_api_url: Option<String>,
    pub zap_api_key: Option<String>,
    pub zap_max_minutes: u64,
    pub cors_allowed_origins: Vec<String>,
    pub allow_private_targets: bool,
    /// Secret token required in X-Rulescan-Internal-Token header.
    /// If None, the backend accepts all requests (dev mode).
    pub internal_token: Option<String>,
    /// AES-256-GCM key used to encrypt `custom_headers`/`login_config` at
    /// rest (they carry live cookies/tokens/passwords the worker needs
    /// verbatim). None means those fields are stored in plaintext, which is
    /// only acceptable for local/dev use.
    pub credential_key: Option<[u8; crate::crypto::KEY_LEN]>,
}

impl AppConfig {
    pub fn from_env() -> Self {
        Self {
            bind_addr: env::var("RULESCAN_BIND_ADDR")
                .unwrap_or_else(|_| "0.0.0.0:5177".to_string()),
            database_url: env::var("DATABASE_URL")
                .ok()
                .filter(|value| !value.is_empty()),
            redis_url: env::var("REDIS_URL").ok().filter(|value| !value.is_empty()),
            rules_path: env::var("RULESCAN_RULES_PATH")
                .unwrap_or_else(|_| "rules/baseline.json".to_string()),
            max_pages_cap: env_usize("RULESCAN_MAX_PAGES_CAP", 500),
            max_crawl_depth: env_usize("RULESCAN_MAX_CRAWL_DEPTH", 12),
            timeout_secs: env_u64("RULESCAN_TIMEOUT_SECS", 12),
            max_body_bytes: env_usize("RULESCAN_MAX_BODY_BYTES", 2_097_152),
            inline_scan_wait_secs: env_u64("RULESCAN_INLINE_SCAN_WAIT_SECS", 20),
            worker_poll_secs: env_u64("RULESCAN_WORKER_POLL_SECS", 2),
            worker_engines: env_list("RULESCAN_WORKER_ENGINES", &["rulescan", "zap"])
                .into_iter()
                .map(|value| value.to_lowercase())
                .collect(),
            stale_job_secs: env_i64("RULESCAN_STALE_JOB_SECS", 900),
            queued_job_stale_secs: env_i64("RULESCAN_QUEUED_JOB_STALE_SECS", 1800),
            max_scan_secs: env_u64("RULESCAN_MAX_SCAN_SECS", 1800),
            active_rule_timeout_secs: env_u64("RULESCAN_ACTIVE_RULE_TIMEOUT_SECS", 20),
            zap_api_url: env::var("RULESCAN_ZAP_API_URL")
                .ok()
                .filter(|value| !value.is_empty()),
            zap_api_key: env::var("RULESCAN_ZAP_API_KEY")
                .ok()
                .filter(|value| !value.is_empty()),
            zap_max_minutes: env_u64("RULESCAN_ZAP_MAX_MINUTES", 60),
            cors_allowed_origins: env_list(
                "RULESCAN_CORS_ORIGINS",
                &["http://localhost:3000", "http://127.0.0.1:3000"],
            ),
            allow_private_targets: env_bool("RULESCAN_ALLOW_PRIVATE_TARGETS", false),
            internal_token: env::var("RULESCAN_INTERNAL_TOKEN")
                .ok()
                .filter(|v| !v.is_empty()),
            credential_key: env::var("RULESCAN_CREDENTIAL_KEY")
                .ok()
                .filter(|v| !v.is_empty())
                .map(|raw| {
                    crate::crypto::parse_key(&raw).unwrap_or_else(|error| {
                        panic!("invalid RULESCAN_CREDENTIAL_KEY: {error:#}")
                    })
                }),
        }
    }

    pub fn clamp_pages(&self, requested: Option<usize>) -> usize {
        requested.unwrap_or(20).clamp(1, self.max_pages_cap)
    }
}

fn env_usize(name: &str, fallback: usize) -> usize {
    env::var(name)
        .ok()
        .and_then(|value| value.parse().ok())
        .unwrap_or(fallback)
}

fn env_u64(name: &str, fallback: u64) -> u64 {
    env::var(name)
        .ok()
        .and_then(|value| value.parse().ok())
        .unwrap_or(fallback)
}

fn env_i64(name: &str, fallback: i64) -> i64 {
    env::var(name)
        .ok()
        .and_then(|value| value.parse().ok())
        .unwrap_or(fallback)
}

fn env_bool(name: &str, fallback: bool) -> bool {
    env::var(name)
        .ok()
        .map(|value| matches!(value.to_lowercase().as_str(), "1" | "true" | "yes" | "on"))
        .unwrap_or(fallback)
}

fn env_list(name: &str, fallback: &[&str]) -> Vec<String> {
    env::var(name)
        .ok()
        .map(|value| {
            value
                .split(',')
                .map(str::trim)
                .filter(|value| !value.is_empty())
                .map(ToString::to_string)
                .collect::<Vec<_>>()
        })
        .filter(|values| !values.is_empty())
        .unwrap_or_else(|| fallback.iter().map(|value| value.to_string()).collect())
}
