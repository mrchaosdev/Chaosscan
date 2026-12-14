use std::{
    collections::{HashMap, HashSet, VecDeque},
    future::Future,
    sync::Arc,
    time::Duration,
};

use anyhow::{Context, Result};
use chrono::Utc;
use reqwest::{
    header::{HeaderMap, HeaderName, HeaderValue},
    redirect::Policy,
    Client,
};
use serde::{Deserialize, Serialize};
use url::Url;

use crate::{
    config::AppConfig,
    rules::{Rule, RuleSet},
};

mod active;
mod auth;
mod browser;
mod budget;
mod crawler;
mod evidence;
mod passive;
mod scope;

use active::{run_active_checks, ActiveCheckContext};
pub use auth::LoginConfig;
use auth::{authenticate_client, safe_username};
use browser::{
    discover_browser_surface, probe_dom_xss, probe_runtime_signals, should_run_browser_discovery,
    should_run_dom_xss, should_run_runtime_signals,
};
use budget::RequestBudget;
use crawler::{
    discover_asset_routes, discover_embedded_routes, discover_form_action_urls,
    discover_same_origin_links, discover_seed_urls, fetch_page, normalize_url, should_crawl_url,
    FormProbe, PageSnapshot,
};
use passive::{
    detect_tech_signals, discover_subdomains_via_crt, evaluate_passive_rules,
    evaluate_passive_rules_for_asset, evaluate_runtime_signal_findings,
};
pub use scope::{normalize_allowed_target, normalize_target};
use scope::{parse_target, same_origin, ScopePolicy};

#[derive(Clone, Deserialize, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct ScanOptions {
    pub max_pages: usize,
    pub active_checks: bool,
    #[serde(default = "default_engine")]
    pub engine: String,
    // Never serialized in API responses to avoid leaking auth tokens.
    #[serde(default, skip_serializing)]
    pub custom_headers: HashMap<String, String>,
    #[serde(default, skip_serializing)]
    pub login: Option<LoginConfig>,
    /// A second account's login, used only by `cross_account_access_probe` to
    /// test horizontal privilege escalation: whichever resources the primary
    /// session can reach are re-requested with this session to see if a
    /// second, unrelated account can also reach them.
    #[serde(default, skip_serializing)]
    pub secondary_login: Option<LoginConfig>,
}

impl std::fmt::Debug for ScanOptions {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let mut header_names: Vec<&String> = self.custom_headers.keys().collect();
        header_names.sort();
        f.debug_struct("ScanOptions")
            .field("max_pages", &self.max_pages)
            .field("active_checks", &self.active_checks)
            .field("engine", &self.engine)
            .field("custom_headers", &header_names)
            .field("login", &self.login)
            .field("secondary_login", &self.secondary_login)
            .finish()
    }
}

#[derive(Clone, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ScanRequest {
    pub target: String,
    pub profile: Option<String>,
    pub max_pages: Option<usize>,
    pub active_checks: Option<bool>,
    pub engine: Option<String>,
    pub authorized: Option<bool>,
    pub engagement_id: Option<String>,
    pub customer_name: Option<String>,
    pub engagement_name: Option<String>,
    pub authorized_by: Option<String>,
    #[serde(default)]
    pub scope_hosts: Vec<String>,
    pub scope_notes: Option<String>,
    #[serde(default)]
    pub custom_headers: HashMap<String, String>,
    #[serde(default)]
    pub login: Option<LoginConfig>,
    #[serde(default)]
    pub secondary_login: Option<LoginConfig>,
    #[serde(default)]
    pub credential_profile_id: Option<String>,
}

#[derive(Clone, Debug, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct ScanProgressEvent {
    pub phase: String,
    pub percent: i32,
    pub pages_seen: usize,
    pub pages_total: usize,
    pub message: String,
}

#[derive(Clone, Debug, Deserialize, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct ScanReport {
    #[serde(skip_serializing_if = "Option::is_none")]
    pub scan_id: Option<String>,
    pub target: String,
    pub started_at: String,
    pub finished_at: String,
    pub options: ScanOptions,
    pub pages: Vec<ScannedPage>,
    pub findings: Vec<ScanFinding>,
}

#[derive(Clone, Debug, Deserialize, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct ScannedPage {
    pub url: String,
    pub status: u16,
    pub title: String,
    pub links: usize,
    pub forms: usize,
}

#[derive(Clone, Debug, Deserialize, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct ScanFinding {
    pub id: String,
    pub title: String,
    pub severity: String,
    pub confidence: String,
    pub url: String,
    pub parameter: Option<String>,
    pub location: String,
    pub evidence: String,
    pub remediation: String,
    pub references: Vec<String>,
    /// Raw probe request (method, URL, truncated body), when captured. Does
    /// not include request headers, so custom auth headers/cookies attached
    /// to the scan (see `ScanOptions::custom_headers`/`login`) never appear
    /// here even unredacted.
    #[serde(default)]
    pub evidence_request: Option<String>,
    /// Raw probe response (status, a fixed allowlist of response headers,
    /// truncated body), when captured. The header allowlist in
    /// `scanner/evidence.rs::evidence_header_summary` is intentionally an
    /// allowlist, not a blocklist: any header added there must be reviewed
    /// for secret-leak risk first (see `set-cookie`'s redaction there for
    /// the pattern to follow).
    #[serde(default)]
    pub evidence_response: Option<String>,
    /// Set only by OOB-capable checks (SSRF/XXE/command-injection) while a
    /// callback confirmation is still pending. Never serialized — it's
    /// resolved (confirmed and cleared, or the finding dropped entirely) by
    /// `resolve_oob_findings` before a `ScanReport` is ever returned, so
    /// callers never observe a finding with this set.
    #[serde(default, skip_serializing)]
    pub oob_token: Option<String>,
}

fn build_scoped_client(
    scope_policy: &ScopePolicy,
    config: &AppConfig,
    custom_headers: Option<&HashMap<String, String>>,
) -> Result<Client> {
    let redirect_scope = scope_policy.clone();
    let mut builder = Client::builder()
        .timeout(Duration::from_secs(config.timeout_secs))
        .redirect(Policy::custom(move |attempt| {
            if redirect_scope.should_follow_redirect(attempt.url(), attempt.previous().len()) {
                attempt.follow()
            } else {
                attempt.stop()
            }
        }))
        .dns_resolver(Arc::new(scope_policy.resolver()))
        .user_agent("RuleScan/0.1 authorized-security-assessment")
        .cookie_store(true);
    if let Some(headers) = custom_headers {
        builder = builder.default_headers(build_default_headers(headers));
    }
    builder.build().context("failed to build HTTP client")
}

#[derive(Clone, Debug, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct AuthCheckReport {
    pub ok: bool,
    pub message: String,
    pub target: String,
    pub landing_url: Option<String>,
    pub checked_at: String,
}

pub async fn check_authentication(
    target: &str,
    custom_headers: &HashMap<String, String>,
    login: Option<&LoginConfig>,
    secondary_login: Option<&LoginConfig>,
    config: &AppConfig,
) -> Result<AuthCheckReport> {
    let scope_policy = ScopePolicy::from_config(config);
    let base_url = parse_target(target)?;
    scope_policy.validate_target(&base_url).await?;
    let client = build_scoped_client(&scope_policy, config, Some(custom_headers))?;
    let report = |ok: bool, message: String, landing_url: Option<String>| AuthCheckReport {
        ok,
        message,
        target: base_url.to_string(),
        landing_url,
        checked_at: Utc::now().to_rfc3339(),
    };

    let Some(login) = login else {
        let response = client
            .get(base_url.clone())
            .send()
            .await
            .with_context(|| format!("could not reach {base_url}"))?;
        let status = response.status().as_u16();
        return Ok(if status == 401 || status == 403 {
            report(
                false,
                format!("Target rejected the profile's headers with HTTP {status}"),
                None,
            )
        } else {
            report(
                true,
                format!(
                    "Target answered HTTP {status} with the profile's headers (header-only \
                     profiles can't prove privilege, only that the headers aren't rejected)"
                ),
                Some(response.url().to_string()),
            )
        });
    };

    let landing = match authenticate_client(&client, &base_url, login, config.max_body_bytes).await
    {
        Ok(landing) => landing,
        Err(error) => return Ok(report(false, format!("{error:#}"), None)),
    };

    if let Some(secondary_login) = secondary_login {
        let secondary = build_scoped_client(&scope_policy, config, None)?;
        if let Err(error) =
            authenticate_client(&secondary, &base_url, secondary_login, config.max_body_bytes).await
        {
            return Ok(report(
                false,
                format!("Primary account signed in, but the second account failed: {error:#}"),
                Some(landing.to_string()),
            ));
        }
        return Ok(report(
            true,
            format!(
                "Both accounts signed in ({} and {})",
                safe_username(&login.username),
                safe_username(&secondary_login.username)
            ),
            Some(landing.to_string()),
        ));
    }

    Ok(report(
        true,
        format!("Signed in as {}", safe_username(&login.username)),
        Some(landing.to_string()),
    ))
}

pub async fn scan_target(
    target: &str,
    options: ScanOptions,
    rules: &RuleSet,
    config: &AppConfig,
) -> Result<ScanReport> {
    scan_target_with_progress(target, options, rules, config, |_| async {}).await
}

pub async fn scan_target_with_progress<F, Fut>(
    target: &str,
    options: ScanOptions,
    rules: &RuleSet,
    config: &AppConfig,
    mut on_progress: F,
) -> Result<ScanReport>
where
    F: FnMut(ScanProgressEvent) -> Fut,
    Fut: Future<Output = ()>,
{
    let start = Utc::now();
    let scope_policy = ScopePolicy::from_config(config);
    let base_url = parse_target(target)?;
    scope_policy.validate_target(&base_url).await?;

    let client = build_scoped_client(&scope_policy, config, Some(&options.custom_headers))?;
    let anonymous_client = if options.custom_headers.is_empty() && options.login.is_none() {
        None
    } else {
        Some(build_scoped_client(&scope_policy, config, None)?)
    };

    // Where the authenticated session landed (e.g. a post-login dashboard),
    // used below to seed the crawl queue — otherwise any page only reachable
    // from there is invisible unless the scan target happens to point at it
    // directly (a pre-existing limitation for every authenticated active
    // check, not just this one).
    let mut login_landing_url: Option<Url> = None;
    if let Some(login) = options.login.as_ref() {
        on_progress(ScanProgressEvent {
            phase: "authenticating".to_string(),
            percent: 1,
            pages_seen: 0,
            pages_total: options.max_pages,
            message: format!("Signing in as {}", safe_username(&login.username)),
        })
        .await;

        login_landing_url = Some(
            authenticate_client(&client, &base_url, login, config.max_body_bytes).await?,
        );

        on_progress(ScanProgressEvent {
            phase: "authenticated".to_string(),
            percent: 2,
            pages_seen: 0,
            pages_total: options.max_pages,
            message: "Authenticated session established".to_string(),
        })
        .await;
    }

    // A second account's session, used only to test whether it can reach
    // resources scoped to the first account (horizontal privilege
    // escalation / cross-account IDOR). Deliberately a clean client with no
    // custom_headers from the primary session, since those may themselves
    // carry the primary account's identity (e.g. a manually-set
    // Authorization header), which would defeat the point of a second,
    // independent session.
    let secondary_client = if let Some(secondary_login) = options.secondary_login.as_ref() {
        let secondary = build_scoped_client(&scope_policy, config, None)
            .context("failed to build secondary HTTP client")?;

        on_progress(ScanProgressEvent {
            phase: "authenticating".to_string(),
            percent: 2,
            pages_seen: 0,
            pages_total: options.max_pages,
            message: format!(
                "Signing in second account as {}",
                safe_username(&secondary_login.username)
            ),
        })
        .await;

        authenticate_client(
            &secondary,
            &base_url,
            secondary_login,
            config.max_body_bytes,
        )
        .await?;
        Some(secondary)
    } else {
        None
    };

    // Bounds total crawl-phase HTTP requests (page fetches with retries,
    // robots.txt, sitemap, API schema probes, JS asset fetches) against the
    // scan's own requested size, not just the page count: up to ~6 requests
    // per crawled page (1 fetch + 1 retry + up to 4 JS asset fetches) plus a
    // fixed overhead for the one-time robots/sitemap/schema discovery pass.
    const CRAWL_REQUEST_BUDGET_MULTIPLIER: usize = 6;
    const CRAWL_REQUEST_BUDGET_OVERHEAD: usize = 32;
    let crawl_request_limit = options
        .max_pages
        .saturating_mul(CRAWL_REQUEST_BUDGET_MULTIPLIER)
        .saturating_add(CRAWL_REQUEST_BUDGET_OVERHEAD);
    let request_budget = Arc::new(RequestBudget::new(crawl_request_limit, crawl_request_limit));

    // Depth 0 = the target itself and its seed URLs (sitemap/robots entry
    // points); each followed link increments depth by one, bounded by
    // `config.max_crawl_depth`.
    let mut queue: VecDeque<(Url, usize)> = VecDeque::from([(base_url.clone(), 0)]);
    for seed in discover_seed_urls(
        &client,
        &base_url,
        options.active_checks,
        config.max_body_bytes,
        &request_budget,
    )
    .await
    {
        queue.push_back((seed, 0));
    }
    if let Some(landing_url) = login_landing_url {
        queue.push_back((normalize_url(landing_url), 0));
    }
    let mut visited = HashSet::new();
    let mut seen_assets = HashSet::new();
    let mut pages = Vec::new();
    let mut findings = Vec::new();
    let mut detected_tech: std::collections::BTreeMap<String, String> =
        std::collections::BTreeMap::new();
    let mut crawled_urls: Vec<Url> = Vec::new();
    let mut form_actions: Vec<Url> = Vec::new();
    let mut form_probes: Vec<FormProbe> = Vec::new();
    let mut form_actions_seen: HashSet<String> = HashSet::new();

    if should_run_browser_discovery(options.active_checks, options.max_pages, config) {
        on_progress(ScanProgressEvent {
            phase: "browser_discovery".to_string(),
            percent: 3,
            pages_seen: 0,
            pages_total: options.max_pages,
            message: "Rendering initial pages to discover SPA/network routes".to_string(),
        })
        .await;

        let browser_surface = discover_browser_surface(
            &base_url,
            &options.custom_headers,
            options.login.as_ref(),
            config,
        )
        .await;
        let mut queued = 0usize;
        for url in browser_surface.urls {
            if pages.len() + queue.len() >= options.max_pages {
                break;
            }
            queue.push_back((url, 0));
            queued += 1;
        }
        for form in browser_surface.forms {
            if form.method.eq_ignore_ascii_case("post")
                && form_actions_seen.insert(form.action_url.to_string())
            {
                form_actions.push(form.action_url.clone());
            }
            form_probes.push(FormProbe {
                method: form.method,
                action_url: form.action_url,
                input_names: form.input_names,
            });
        }
        let warning_suffix = browser_surface
            .warnings
            .first()
            .map(|warning| format!(" ({warning})"))
            .unwrap_or_default();
        on_progress(ScanProgressEvent {
            phase: "browser_discovery".to_string(),
            percent: 5,
            pages_seen: 0,
            pages_total: options.max_pages,
            message: format!("Browser discovery queued {queued} rendered route(s){warning_suffix}"),
        })
        .await;
    }

    on_progress(ScanProgressEvent {
        phase: "crawling".to_string(),
        percent: 1,
        pages_seen: 0,
        pages_total: options.max_pages,
        message: format!("Starting crawl for {base_url}"),
    })
    .await;

    const CRAWL_CONCURRENCY: usize = 8;
    let mut in_flight: tokio::task::JoinSet<anyhow::Result<(usize, PageSnapshot)>> =
        tokio::task::JoinSet::new();

    // Seed initial concurrent slots
    while in_flight.len() < CRAWL_CONCURRENCY && pages.len() + in_flight.len() < options.max_pages {
        match queue.pop_front() {
            None => break,
            Some((url, depth)) => {
                let normalized = normalize_url(url);
                if visited.insert(normalized.clone()) {
                    let c = client.clone();
                    let mb = config.max_body_bytes;
                    let b = Arc::clone(&request_budget);
                    in_flight.spawn(async move {
                        fetch_page(&c, normalized, mb, &b).await.map(|s| (depth, s))
                    });
                }
            }
        }
    }

    while let Some(join_result) = in_flight.join_next().await {
        let result = match join_result {
            Ok(r) => r,
            Err(e) => {
                tracing::warn!(error = %e, "crawl task panicked");
                continue;
            }
        };

        let (depth, snapshot) = match result {
            Err(error) if pages.is_empty() && in_flight.is_empty() => return Err(error),
            Err(error) => {
                tracing::warn!(error = %error, "skipping page");
                while in_flight.len() < CRAWL_CONCURRENCY
                    && pages.len() + in_flight.len() < options.max_pages
                {
                    match queue.pop_front() {
                        None => break,
                        Some((url, depth)) => {
                            let normalized = normalize_url(url);
                            if visited.insert(normalized.clone()) {
                                let c = client.clone();
                                let mb = config.max_body_bytes;
                                let b = Arc::clone(&request_budget);
                                in_flight.spawn(async move {
                                    fetch_page(&c, normalized, mb, &b).await.map(|s| (depth, s))
                                });
                            }
                        }
                    }
                }
                continue;
            }
            Ok(pair) => pair,
        };

        findings.extend(evaluate_passive_rules(&snapshot, rules));
        detect_tech_signals(&snapshot, &mut detected_tech);

        // Collect POST form action URLs for stored-XSS / active form probing
        for form in &snapshot.forms {
            if !form.action.is_empty() {
                if let Ok(action_url) = snapshot.url.join(&form.action) {
                    let action_url = normalize_url(action_url);
                    if same_origin(&action_url, &base_url) {
                        form_probes.push(FormProbe {
                            method: form.method.clone(),
                            action_url: action_url.clone(),
                            input_names: form.input_names.clone(),
                        });
                    }
                    if !form.method.eq_ignore_ascii_case("post") {
                        continue;
                    }
                    if form_actions_seen.insert(action_url.to_string()) {
                        form_actions.push(action_url);
                    }
                }
            }
        }

        let mut discovered_links =
            discover_same_origin_links(&snapshot.body, &snapshot.url, &base_url);
        discovered_links.extend(discover_form_action_urls(&snapshot, &base_url));
        discovered_links.extend(discover_embedded_routes(
            &snapshot.body,
            &snapshot.url,
            &base_url,
        ));
        let (asset_links, fetched_assets) = discover_asset_routes(
            &client,
            &snapshot,
            &base_url,
            &mut seen_assets,
            config.max_body_bytes,
            &request_budget,
        )
        .await;
        discovered_links.extend(asset_links);
        for (asset_url, asset_body) in &fetched_assets {
            findings.extend(evaluate_passive_rules_for_asset(
                asset_url,
                asset_body,
                rules,
            ));
        }

        if depth < config.max_crawl_depth {
            for link in discovered_links {
                if pages.len() + queue.len() + in_flight.len() >= options.max_pages {
                    break;
                }
                if should_crawl_url(&link) && !visited.contains(&link) {
                    queue.push_back((link, depth + 1));
                }
            }
        }

        crawled_urls.push(snapshot.url.clone());
        pages.push(ScannedPage {
            url: snapshot.url.to_string(),
            status: snapshot.status,
            title: snapshot.title,
            links: snapshot.links,
            forms: snapshot.forms.len(),
        });

        let crawl_weight = if options.active_checks { 70 } else { 95 };
        let percent = (((pages.len() as f32 / options.max_pages.max(1) as f32)
            * crawl_weight as f32)
            .round() as i32)
            .clamp(1, crawl_weight);
        on_progress(ScanProgressEvent {
            phase: "crawling".to_string(),
            percent,
            pages_seen: pages.len(),
            pages_total: options.max_pages,
            message: format!(
                "Crawled {} of up to {} URLs",
                pages.len(),
                options.max_pages
            ),
        })
        .await;

        // Fill more concurrent slots from queue
        while in_flight.len() < CRAWL_CONCURRENCY
            && pages.len() + in_flight.len() < options.max_pages
        {
            match queue.pop_front() {
                None => break,
                Some((url, depth)) => {
                    let normalized = normalize_url(url);
                    if visited.insert(normalized.clone()) {
                        let c = client.clone();
                        let mb = config.max_body_bytes;
                        let b = Arc::clone(&request_budget);
                        in_flight.spawn(async move {
                            fetch_page(&c, normalized, mb, &b).await.map(|s| (depth, s))
                        });
                    }
                }
            }
        }
    }

    if let Some(subdomain_rule) = rules
        .rules
        .iter()
        .find(|rule| rule.enabled && rule.check == "subdomain_enum_passive")
    {
        if let Some(host) = base_url.host_str() {
            let subdomains = discover_subdomains_via_crt(host).await;
            if !subdomains.is_empty() {
                findings.push(finding(
                    subdomain_rule,
                    &base_url,
                    None,
                    "certificate transparency",
                    format!(
                        "{} related subdomain(s) found via certificate transparency logs (crt.sh), not otherwise crawled: {}",
                        subdomains.len(),
                        subdomains.join(", ")
                    ),
                ));
            }
        }
    }

    if !detected_tech.is_empty() {
        if let Some(tech_rule) = rules
            .rules
            .iter()
            .find(|rule| rule.enabled && rule.check == "tech_fingerprint")
        {
            let summary = detected_tech
                .iter()
                .map(|(name, url)| format!("{name} (seen at {url})"))
                .collect::<Vec<_>>()
                .join("; ");
            findings.push(finding(
                tech_rule,
                &base_url,
                None,
                "attack surface",
                format!("Detected technology stack: {summary}"),
            ));
        }
    }

    if options.active_checks {
        on_progress(ScanProgressEvent {
            phase: "active_checks".to_string(),
            percent: 75,
            pages_seen: pages.len(),
            pages_total: options.max_pages,
            message: "Running active checks against crawled surface".to_string(),
        })
        .await;
        let active_context = ActiveCheckContext {
            client: &client,
            secondary_client: secondary_client.as_ref(),
            base_url: &base_url,
            crawled_urls: &crawled_urls,
            form_actions: &form_actions,
            form_probes: &form_probes,
            rules,
            max_body_bytes: config.max_body_bytes,
            active_rule_timeout_secs: config.active_rule_timeout_secs,
            pages_total: options.max_pages,
            anonymous_client: anonymous_client.as_ref(),
            oob_base_url: config.oob_base_url.as_deref(),
        };
        findings.extend(run_active_checks(active_context, &mut on_progress).await);
        resolve_oob_findings(&mut findings, config).await;

        // DOM-based XSS: a dedicated phase (not a run_active_rule check) since
        // rendering pages in a real browser blows past the per-rule active
        // timeout, and it needs the browser plumbing active checks don't
        // carry. Gated on the RS-ACTIVE-XSS-DOM rule being enabled so it's
        // toggleable per rule profile like any other rule.
        if should_run_dom_xss(options.active_checks, config) {
            if let Some(dom_rule) = rules
                .rules
                .iter()
                .find(|rule| rule.enabled && rule.check == "dom_xss_probe")
            {
                on_progress(ScanProgressEvent {
                    phase: "dom_xss".to_string(),
                    percent: 93,
                    pages_seen: pages.len(),
                    pages_total: options.max_pages,
                    message: "Rendering pages to detect DOM-based XSS".to_string(),
                })
                .await;

                let mut candidate_urls: Vec<Url> = vec![base_url.clone()];
                for url in &crawled_urls {
                    if !candidate_urls.iter().any(|existing| existing == url) {
                        candidate_urls.push(url.clone());
                    }
                }

                let (dom_findings, dom_warnings) = probe_dom_xss(
                    &base_url,
                    &candidate_urls,
                    &options.custom_headers,
                    options.login.as_ref(),
                    config,
                )
                .await;

                for hit in dom_findings {
                    findings.push(finding(
                        dom_rule,
                        &hit.url,
                        Some(hit.source.clone()),
                        "browser DOM",
                        format!(
                            "Confirmed DOM-based XSS: payload executed via {} ({} sink). Payload: {}",
                            hit.source, hit.sink, hit.payload
                        ),
                    ));
                }
                for warning in dom_warnings {
                    tracing::info!(warning = %warning, "dom xss probe warning");
                }
            }
        }

        // Runtime signals (console output, actual localStorage/sessionStorage
        // values, same-origin XHR/fetch response bodies) -- also a dedicated
        // browser phase for the same reason DOM XSS is: this needs a real
        // page load, not a per-rule HTTP probe. Reuses whichever of
        // RS-PASSIVE-SENSITIVE-DATA / RS-PASSIVE-JWT-IN-STORAGE are enabled
        // rather than gating on one specific rule, since it can produce
        // either depending on what it captures.
        if should_run_runtime_signals(options.active_checks, config) {
            on_progress(ScanProgressEvent {
                phase: "runtime_signals".to_string(),
                percent: 94,
                pages_seen: pages.len(),
                pages_total: options.max_pages,
                message: "Capturing console/storage/network signals in a real browser".to_string(),
            })
            .await;

            let mut candidate_urls: Vec<Url> = vec![base_url.clone()];
            for url in &crawled_urls {
                if !candidate_urls.iter().any(|existing| existing == url) {
                    candidate_urls.push(url.clone());
                }
            }

            let (signals, signal_warnings) = probe_runtime_signals(
                &base_url,
                &candidate_urls,
                &options.custom_headers,
                options.login.as_ref(),
                config,
            )
            .await;

            findings.extend(evaluate_runtime_signal_findings(&signals, rules));
            for warning in signal_warnings {
                tracing::info!(warning = %warning, "runtime signals probe warning");
            }
        }

        on_progress(ScanProgressEvent {
            phase: "finalizing".to_string(),
            percent: 95,
            pages_seen: pages.len(),
            pages_total: options.max_pages,
            message: "Finalizing findings".to_string(),
        })
        .await;
    }

    finalize_findings(&mut findings);

    let finished = Utc::now();
    Ok(ScanReport {
        scan_id: None,
        target: base_url.to_string(),
        started_at: start.to_rfc3339(),
        finished_at: finished.to_rfc3339(),
        options,
        pages,
        findings,
    })
}

fn default_engine() -> String {
    "rulescan".to_string()
}

fn build_default_headers(custom_headers: &HashMap<String, String>) -> HeaderMap {
    let mut default_headers = HeaderMap::new();
    for (name, value) in custom_headers {
        if let (Ok(header_name), Ok(header_value)) = (
            HeaderName::from_bytes(name.trim().as_bytes()),
            HeaderValue::from_str(value.trim()),
        ) {
            default_headers.insert(header_name, header_value);
        }
    }
    default_headers
}

async fn response_text(response: reqwest::Response, max_body_bytes: usize) -> String {
    match response.bytes().await {
        Ok(bytes) => {
            let cap = bytes.len().min(max_body_bytes);
            String::from_utf8_lossy(&bytes[..cap]).to_string()
        }
        Err(_) => String::new(),
    }
}

fn finding(
    rule: &Rule,
    url: &Url,
    parameter: Option<String>,
    location: &str,
    evidence: String,
) -> ScanFinding {
    ScanFinding {
        id: rule.id.clone(),
        title: rule.title.clone(),
        severity: rule.severity.clone(),
        confidence: rule
            .confidence
            .clone()
            .unwrap_or_else(|| "medium".to_string()),
        url: url.to_string(),
        parameter: parameter.filter(|value| !value.is_empty()),
        location: location.to_string(),
        evidence,
        remediation: rule.remediation.clone(),
        references: rule.references.clone(),
        evidence_request: None,
        evidence_response: None,
        oob_token: None,
    }
}

/// Resolves every finding tagged with a pending `oob_token` (set by the
/// SSRF/XXE/command-injection checks when they send a blind-confirmation
/// probe): confirmed callbacks are upgraded to high confidence with real
/// evidence and kept; everything else is dropped, since an unconfirmed
/// "we sent a probe, nothing came back" finding is noise, not a result — the
/// same philosophy the in-band-only versions of these checks already use
/// (no signal match = no finding).
async fn resolve_oob_findings(findings: &mut Vec<ScanFinding>, config: &AppConfig) {
    let tokens: Vec<String> = findings.iter().filter_map(|f| f.oob_token.clone()).collect();
    if tokens.is_empty() {
        return;
    }

    let Some(base_url) = config.oob_base_url.as_deref() else {
        findings.retain(|f| f.oob_token.is_none());
        return;
    };

    tokio::time::sleep(Duration::from_secs(config.oob_wait_secs)).await;

    let hits = fetch_oob_hits(base_url, &tokens, config.internal_token.as_deref())
        .await
        .unwrap_or_default();

    findings.retain_mut(|finding| {
        let Some(token) = finding.oob_token.take() else {
            return true;
        };
        match hits.get(&token).and_then(|h| h.first()) {
            Some(hit) => {
                finding.confidence = "high".to_string();
                finding.evidence.push_str(&format!(
                    "\n\nOOB callback confirmed: {} {} from {} at {}",
                    hit.method,
                    hit.path,
                    hit.source,
                    hit.received_at.to_rfc3339()
                ));
                finding.evidence_response = Some(format!(
                    "{} {}\nSource: {}\n{}\n\n{}",
                    hit.method, hit.path, hit.source, hit.headers_summary, hit.body_sample
                ));
                true
            }
            None => false,
        }
    });
}

async fn fetch_oob_hits(
    base_url: &str,
    tokens: &[String],
    internal_token: Option<&str>,
) -> Option<HashMap<String, Vec<crate::oob::OobHit>>> {
    let client = Client::builder()
        .timeout(Duration::from_secs(10))
        .build()
        .ok()?;
    let query_url = format!("{base_url}/api/internal/oob/hits?tokens={}", tokens.join(","));
    let mut request = client.get(query_url);
    if let Some(token) = internal_token {
        request = request.header("x-rulescan-internal-token", token);
    }
    request.send().await.ok()?.json().await.ok()
}

fn finalize_findings(findings: &mut Vec<ScanFinding>) {
    findings.sort_by(|a, b| {
        severity_rank(&b.severity)
            .cmp(&severity_rank(&a.severity))
            .then_with(|| confidence_rank(&b.confidence).cmp(&confidence_rank(&a.confidence)))
            .then_with(|| a.title.cmp(&b.title))
            .then_with(|| a.url.cmp(&b.url))
    });

    let mut seen = HashSet::new();
    findings.retain(|finding| seen.insert(finding_dedupe_key(finding)));
}

fn finding_dedupe_key(finding: &ScanFinding) -> String {
    let location = finding
        .parameter
        .as_deref()
        .filter(|value| !value.trim().is_empty())
        .unwrap_or(&finding.location)
        .trim()
        .to_lowercase();

    let url = finding.url.trim().to_lowercase();
    if finding.location.eq_ignore_ascii_case("response header") {
        return format!("response-header|{url}|{location}");
    }

    format!("{}|{url}|{location}", finding.id.to_lowercase())
}

fn severity_rank(severity: &str) -> u8 {
    match severity.to_lowercase().as_str() {
        "critical" => 5,
        "high" => 4,
        "medium" => 3,
        "low" => 2,
        "info" => 1,
        _ => 0,
    }
}

fn confidence_rank(confidence: &str) -> u8 {
    match confidence.to_lowercase().as_str() {
        "high" => 3,
        "medium" => 2,
        "low" => 1,
        _ => 0,
    }
}

fn sample(value: &str, max_chars: usize) -> String {
    let mut output = value.replace(['\r', '\n', '\t'], " ");
    if output.chars().count() > max_chars {
        output = output.chars().take(max_chars).collect::<String>();
        output.push_str("...");
    }
    output
}
