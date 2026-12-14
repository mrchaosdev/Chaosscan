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
    pub worker_heartbeat_secs: u64,
    pub worker_heartbeat_stale_secs: i64,
    pub job_max_attempts: i32,
    /// How long finished scan runs keep their encrypted/plaintext credential
    /// columns before the worker nulls them out. `0` disables the purge
    /// (keep credentials forever) — not recommended once real client
    /// secrets are in play.
    pub credential_retention_days: i64,
    /// How often the worker checks for credentials past their retention
    /// window. Deliberately separate from `worker_poll_secs`, which can run
    /// many times per second under load — this is a maintenance sweep, not
    /// a per-poll check.
    pub credential_purge_interval_secs: u64,
    pub max_scan_secs: u64,
    pub active_rule_timeout_secs: u64,
    pub browser_discovery_enabled: bool,
    pub browser_discovery_command: String,
    pub browser_discovery_script: String,
    pub browser_discovery_timeout_secs: u64,
    pub browser_discovery_max_pages: usize,
    pub browser_discovery_max_urls: usize,
    pub browser_discovery_min_pages: usize,
    /// Headless-browser DOM XSS detection. Reuses `browser_discovery_command`
    /// (the `node` binary) but a separate script + its own enable flag,
    /// timeout budget, and per-scan URL cap, since it's a heavier, opt-in
    /// pass (and needs Chromium in the runtime image, same as discovery).
    pub dom_xss_enabled: bool,
    pub dom_xss_script: String,
    pub dom_xss_timeout_secs: u64,
    pub dom_xss_max_urls: usize,
    /// Headless-browser runtime signal capture: console output, actual
    /// localStorage/sessionStorage values, and same-origin XHR/fetch
    /// response bodies -- content a plain HTTP crawl never sees, since a lot
    /// of it (secrets/JWTs in bundled client JS, API responses with more
    /// fields than the UI renders) only exists once the page's own JS runs.
    /// Same command/heavier-opt-in-pass shape as DOM XSS.
    pub runtime_signals_enabled: bool,
    pub runtime_signals_script: String,
    pub runtime_signals_timeout_secs: u64,
    pub runtime_signals_max_urls: usize,
    pub zap_api_url: Option<String>,
    pub zap_api_key: Option<String>,
    pub zap_max_minutes: u64,
    /// Nmap engine: unprivileged TCP-connect port scan (`-sT -Pn`, no
    /// `NET_RAW`/`NET_ADMIN` needed). `nmap` ships in Debian's default repo,
    /// so this is just a binary name/path.
    pub nmap_binary: String,
    pub nmap_top_ports: usize,
    pub nmap_timeout_secs: u64,
    /// Nikto engine: Nikto has no Debian bookworm package, so the worker
    /// image clones its (pure Perl) source instead — invoked as
    /// `nikto_command nikto_script ...` (`perl /opt/nikto/program/nikto.pl`),
    /// mirroring the command+script split already used for browser discovery.
    pub nikto_command: String,
    pub nikto_script: String,
    pub nikto_timeout_secs: u64,
    /// Base URL this process (or whatever sits in front of it once a public
    /// domain is added) is reachable at for out-of-band callback confirmation
    /// of blind SSRF/XXE/command-injection. Must be reachable from the
    /// *scan target*, not just from the scanner. `None` disables the OOB
    /// probe variants entirely — existing in-band-only detection is
    /// unaffected either way.
    pub oob_base_url: Option<String>,
    /// How long a scan waits after active checks finish for OOB-tagged
    /// findings to receive a callback before finalizing results. Bounds
    /// added scan latency; a callback that arrives after this window is
    /// simply missed (the tentative finding is dropped), not a crash.
    pub oob_wait_secs: u64,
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
            worker_heartbeat_secs: env_u64("RULESCAN_WORKER_HEARTBEAT_SECS", 15).max(1),
            worker_heartbeat_stale_secs: env_i64("RULESCAN_WORKER_HEARTBEAT_STALE_SECS", 120)
                .max(5),
            job_max_attempts: env_i64("RULESCAN_JOB_MAX_ATTEMPTS", 3).clamp(1, 20) as i32,
            credential_retention_days: env_i64("RULESCAN_CREDENTIAL_RETENTION_DAYS", 90),
            credential_purge_interval_secs: env_u64("RULESCAN_CREDENTIAL_PURGE_INTERVAL_SECS", 3600),
            max_scan_secs: env_u64("RULESCAN_MAX_SCAN_SECS", 1800),
            active_rule_timeout_secs: env_u64("RULESCAN_ACTIVE_RULE_TIMEOUT_SECS", 20),
            browser_discovery_enabled: env_bool("RULESCAN_BROWSER_DISCOVERY", true),
            browser_discovery_command: env::var("RULESCAN_BROWSER_DISCOVERY_COMMAND")
                .ok()
                .filter(|value| !value.is_empty())
                .unwrap_or_else(|| "node".to_string()),
            browser_discovery_script: env::var("RULESCAN_BROWSER_DISCOVERY_SCRIPT")
                .ok()
                .filter(|value| !value.is_empty())
                .unwrap_or_else(|| "scripts/browser-discover.mjs".to_string()),
            browser_discovery_timeout_secs: env_u64("RULESCAN_BROWSER_DISCOVERY_TIMEOUT_SECS", 30),
            browser_discovery_max_pages: env_usize("RULESCAN_BROWSER_DISCOVERY_MAX_PAGES", 12),
            browser_discovery_max_urls: env_usize("RULESCAN_BROWSER_DISCOVERY_MAX_URLS", 180),
            browser_discovery_min_pages: env_usize(
                "RULESCAN_BROWSER_DISCOVERY_MIN_SCAN_PAGES",
                100,
            ),
            dom_xss_enabled: env_bool("RULESCAN_DOM_XSS", true),
            dom_xss_script: env::var("RULESCAN_DOM_XSS_SCRIPT")
                .ok()
                .filter(|value| !value.is_empty())
                .unwrap_or_else(|| "scripts/dom-xss-probe.mjs".to_string()),
            dom_xss_timeout_secs: env_u64("RULESCAN_DOM_XSS_TIMEOUT_SECS", 60),
            dom_xss_max_urls: env_usize("RULESCAN_DOM_XSS_MAX_URLS", 15),
            runtime_signals_enabled: env_bool("RULESCAN_RUNTIME_SIGNALS", true),
            runtime_signals_script: env::var("RULESCAN_RUNTIME_SIGNALS_SCRIPT")
                .ok()
                .filter(|value| !value.is_empty())
                .unwrap_or_else(|| "scripts/browser-runtime-signals-probe.mjs".to_string()),
            runtime_signals_timeout_secs: env_u64("RULESCAN_RUNTIME_SIGNALS_TIMEOUT_SECS", 45),
            runtime_signals_max_urls: env_usize("RULESCAN_RUNTIME_SIGNALS_MAX_URLS", 8),
            zap_api_url: env::var("RULESCAN_ZAP_API_URL")
                .ok()
                .filter(|value| !value.is_empty()),
            zap_api_key: env::var("RULESCAN_ZAP_API_KEY")
                .ok()
                .filter(|value| !value.is_empty()),
            zap_max_minutes: env_u64("RULESCAN_ZAP_MAX_MINUTES", 60),
            nmap_binary: env::var("RULESCAN_NMAP_BINARY")
                .ok()
                .filter(|value| !value.is_empty())
                .unwrap_or_else(|| "nmap".to_string()),
            nmap_top_ports: env_usize("RULESCAN_NMAP_TOP_PORTS", 1000),
            nmap_timeout_secs: env_u64("RULESCAN_NMAP_TIMEOUT_SECS", 300),
            nikto_command: env::var("RULESCAN_NIKTO_COMMAND")
                .ok()
                .filter(|value| !value.is_empty())
                .unwrap_or_else(|| "perl".to_string()),
            nikto_script: env::var("RULESCAN_NIKTO_SCRIPT")
                .ok()
                .filter(|value| !value.is_empty())
                .unwrap_or_else(|| "/opt/nikto/program/nikto.pl".to_string()),
            nikto_timeout_secs: env_u64("RULESCAN_NIKTO_TIMEOUT_SECS", 600),
            oob_base_url: env::var("RULESCAN_OOB_BASE_URL")
                .ok()
                .filter(|value| !value.is_empty())
                .map(|value| value.trim_end_matches('/').to_string()),
            oob_wait_secs: env_u64("RULESCAN_OOB_WAIT_SECS", 5),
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
