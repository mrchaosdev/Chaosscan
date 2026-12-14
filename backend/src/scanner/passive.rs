use std::{collections::HashSet, time::Duration};

use reqwest::{
    header::{HeaderMap, SET_COOKIE},
    Client,
};
use scraper::{Html, Selector};
use url::Url;

use crate::rules::{Rule, RuleMode, RuleSet};

use super::{crawler::PageSnapshot, evidence::header_value, finding, sample, ScanFinding};

pub(super) fn evaluate_passive_rules(page: &PageSnapshot, rules: &RuleSet) -> Vec<ScanFinding> {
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
            "sensitive_data_exposure" => check_sensitive_data_exposure(page, rule, &mut findings),
            _ => {}
        }
    }

    findings
}

/// Runs the subset of passive checks that make sense against a raw
/// JavaScript bundle's text -- not the full `evaluate_passive_rules` set,
/// since checks like missing-security-header or CSRF-token-detection are
/// meaningless outside an HTML response.
///
/// Exists because `should_crawl_url` (crawler.rs) deliberately excludes
/// `.js`/`.mjs` and `/_next/static/`, `/static/`, `/assets/` paths from the
/// main page queue, so passive checks never used to see bundled client-side
/// code at all -- exactly where an AI-assisted/"vibe coded" app is most
/// likely to have a hardcoded API key or push a JWT into localStorage,
/// since that's where 100% of its client logic lives. `discover_asset_routes`
/// already fetches a handful of same-origin JS assets per page (to mine
/// embedded API routes from them); this reuses that same fetched body
/// instead of discarding it after route-mining.
pub(super) fn evaluate_passive_rules_for_asset(
    asset_url: &Url,
    body: &str,
    rules: &RuleSet,
) -> Vec<ScanFinding> {
    let snapshot = PageSnapshot {
        url: asset_url.clone(),
        status: 200,
        headers: HeaderMap::new(),
        body: body.to_string(),
        title: String::new(),
        links: 0,
        forms: Vec::new(),
        assets: Vec::new(),
    };
    let mut findings = Vec::new();

    for rule in rules
        .rules
        .iter()
        .filter(|rule| rule.enabled && rule.mode == RuleMode::Passive)
    {
        match rule.check.as_str() {
            "sensitive_data_exposure" => check_sensitive_data_exposure(&snapshot, rule, &mut findings),
            "jwt_storage_detect" => check_jwt_storage_detect(&snapshot, rule, &mut findings),
            _ => {}
        }
    }

    findings
}

/// Best-effort naive root-domain guess (last two labels). Doesn't consult a
/// public-suffix list, so it's wrong for multi-part TLDs like "co.uk" — an
/// accepted limitation for a best-effort discovery feature.
fn root_domain_guess(host: &str) -> String {
    let parts: Vec<&str> = host.split('.').collect();
    if parts.len() <= 2 {
        host.to_string()
    } else {
        parts[parts.len() - 2..].join(".")
    }
}

/// Passive subdomain discovery via certificate-transparency logs (crt.sh).
/// Uses a fresh, minimal HTTP client — deliberately NOT the scan's configured
/// client, since that one carries the target's auth headers (Authorization/
/// Cookie), which must never be sent to a third-party service. Best-effort:
/// any failure or timeout just yields an empty list without affecting the
/// rest of the scan.
pub(super) async fn discover_subdomains_via_crt(host: &str) -> Vec<String> {
    let root = root_domain_guess(host);
    let query_url = format!("https://crt.sh/?q=%.{root}&output=json");

    let Ok(client) = Client::builder()
        .timeout(Duration::from_secs(6))
        .user_agent("RuleScan/0.1 authorized-security-assessment")
        .build()
    else {
        return Vec::new();
    };

    let Ok(Ok(response)) =
        tokio::time::timeout(Duration::from_secs(8), client.get(&query_url).send()).await
    else {
        return Vec::new();
    };
    let Ok(Ok(text)) = tokio::time::timeout(Duration::from_secs(8), response.text()).await else {
        return Vec::new();
    };
    let Ok(entries) = serde_json::from_str::<Vec<serde_json::Value>>(&text) else {
        return Vec::new();
    };

    let mut names: HashSet<String> = HashSet::new();
    for entry in entries {
        if let Some(name_value) = entry.get("name_value").and_then(|v| v.as_str()) {
            for line in name_value.split('\n') {
                let candidate = line.trim().trim_start_matches("*.").to_lowercase();
                if !candidate.is_empty() && candidate.contains('.') && candidate != host {
                    names.insert(candidate);
                }
            }
        }
    }

    let mut list: Vec<String> = names.into_iter().collect();
    list.sort();
    list.truncate(200);
    list
}

/// Attack-surface fingerprinting derived entirely from already-crawled page data
/// (no extra requests): CMS/framework asset paths, JS library signatures, meta
/// generator tags, and session-cookie naming conventions. Accumulates into a
/// scan-wide map (technology -> first URL observed) rather than emitting a
/// finding per page.
pub(super) fn detect_tech_signals(
    page: &PageSnapshot,
    detected: &mut std::collections::BTreeMap<String, String>,
) {
    let body_lower = page.body.to_lowercase();

    let mut record = |name: String| {
        detected.entry(name).or_insert_with(|| page.url.to_string());
    };

    if let Some(server) = header_value(&page.headers, "server") {
        if !server.trim().is_empty() {
            record(format!("Server: {server}"));
        }
    }
    if let Some(powered) = header_value(&page.headers, "x-powered-by") {
        if !powered.trim().is_empty() {
            record(format!("X-Powered-By: {powered}"));
        }
    }

    if let Some(gen_idx) = body_lower.find("name=\"generator\"") {
        let window_end = (gen_idx + 300).min(body_lower.len());
        let window = &body_lower[gen_idx..window_end];
        if let Some(c_idx) = window.find("content=") {
            let after = &window[c_idx + 8..];
            if let Some(quote) = after.chars().next().filter(|c| *c == '"' || *c == '\'') {
                if let Some(end_rel) = after[quote.len_utf8()..].find(quote) {
                    let value = after[quote.len_utf8()..quote.len_utf8() + end_rel].trim();
                    if !value.is_empty() {
                        record(format!("Generator: {value}"));
                    }
                }
            }
        }
    }

    let path_sigs: &[(&str, &str)] = &[
        ("/wp-content/", "WordPress"),
        ("/wp-includes/", "WordPress"),
        ("wp-json", "WordPress (REST API)"),
        ("/sites/default/", "Drupal"),
        ("/media/com_", "Joomla"),
        ("/_next/", "Next.js"),
        ("/static/js/main.", "Create React App"),
        ("/umbraco/", "Umbraco"),
        ("/typo3", "TYPO3"),
        ("cdn.shopify.com", "Shopify"),
        ("/cgi-bin/", "CGI"),
    ];
    for (sig, name) in path_sigs {
        if body_lower.contains(sig) {
            record((*name).to_string());
        }
    }

    let js_sigs: &[(&str, &str)] = &[
        ("react-dom", "React"),
        ("ng-version", "Angular"),
        ("vue.js", "Vue.js"),
        ("__next_data__", "Next.js"),
        ("jquery", "jQuery"),
        ("bootstrap", "Bootstrap"),
        ("laravel", "Laravel"),
    ];
    for (sig, name) in js_sigs {
        if body_lower.contains(sig) {
            record((*name).to_string());
        }
    }

    if let Some(set_cookie) = header_value(&page.headers, "set-cookie") {
        let cookie_lower = set_cookie.to_lowercase();
        let cookie_sigs: &[(&str, &str)] = &[
            ("phpsessid", "PHP"),
            ("jsessionid", "Java (JSP/Servlet)"),
            ("laravel_session", "Laravel"),
            ("connect.sid", "Express/Node.js"),
            ("asp.net_sessionid", "ASP.NET"),
            ("django", "Django"),
        ];
        for (sig, name) in cookie_sigs {
            if cookie_lower.contains(sig) {
                record((*name).to_string());
            }
        }
    }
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
        "Access-Control-Allow-Origin: * with Access-Control-Allow-Credentials: true. Browsers refuse this combination, so credentialed cross-origin reads fail; the header pair signals a misconfigured CORS policy.".to_string()
    } else {
        "Access-Control-Allow-Origin: * lets any website read this response, but never with the visitor's cookies, so it exposes only what an anonymous request could fetch. It matters only if this response holds non-public data, such as on an intranet host.".to_string()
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
                format!("Session identifier '{key}' transmitted in URL -- visible in access logs, Referer headers, and browser history."),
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
            format!("Cache-Control: {cc} -- does not include no-store or private.")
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

fn check_subdomain_takeover_passive(
    page: &PageSnapshot,
    rule: &Rule,
    findings: &mut Vec<ScanFinding>,
) {
    let body_lower = page.body.to_lowercase();

    let sigs: &[(&str, &str)] = &[
        (
            "there isn't a github pages site here",
            "GitHub Pages -- unclaimed repository",
        ),
        ("no such app", "Heroku -- unclaimed app"),
        ("no such app.", "Heroku -- unclaimed app"),
        ("nosuchbucket", "AWS S3 -- unclaimed bucket"),
        (
            "the specified bucket does not exist",
            "AWS S3 -- unclaimed bucket",
        ),
        (
            "repository not found",
            "Bitbucket Pages -- unclaimed repository",
        ),
        ("not found - request id:", "Netlify -- unclaimed site"),
        (
            "fastly error: unknown domain",
            "Fastly -- unclaimed CDN origin",
        ),
        (
            "sorry, this shop is currently unavailable",
            "Shopify -- unclaimed store",
        ),
        (
            "this uservoice subdomain is currently available",
            "UserVoice -- unclaimed instance",
        ),
        (
            "this domain is not configured",
            "Zendesk -- unclaimed help center",
        ),
        ("help center closed", "Zendesk -- help center closed"),
        ("project not found", "Surge.sh -- unclaimed project"),
        (
            "page not found - squarespace",
            "Squarespace -- unclaimed site",
        ),
        (
            "404 web site not found",
            "Azure App Service -- unclaimed site",
        ),
        (
            "web app you have attempted to reach is not available",
            "Azure -- unclaimed web app",
        ),
        (
            "the request could not be satisfied",
            "AWS CloudFront -- origin misconfigured",
        ),
        ("doesn't exist", "Ghost -- unclaimed blog"),
        ("unrecognized domain", "Unbounce -- unclaimed page"),
    ];

    let requires_corroboration: &[(&str, &str)] = &[
        ("doesn't exist", "ghost"),
        ("unrecognized domain", "unbounce"),
    ];

    const MAX_TAKEOVER_PAGE_BYTES: usize = 6000;
    if page.body.len() > MAX_TAKEOVER_PAGE_BYTES {
        return;
    }

    for (sig, service) in sigs {
        let corroborated = requires_corroboration
            .iter()
            .find(|(s, _)| s == sig)
            .map(|(_, corroborator)| body_lower.contains(corroborator))
            .unwrap_or(true);
        if body_lower.contains(sig) && corroborated {
            findings.push(finding(
                rule,
                &page.url,
                Some(service.to_string()),
                "passive",
                format!(
                    "Subdomain takeover possible: {service}. \
Page contains '{}' -- this domain may be claimable on the hosting provider.",
                    sig
                ),
            ));
            return; // one finding per page
        }
    }
}

// --- IDOR probe ---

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
                        oob_token: None,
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
                        evidence_request: None,
                        evidence_response: None,
                    });
                    return; // one finding per page is enough
                }
            }
            search_from = abs_pos + fn_lower.len();
        }
    }
}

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
                    oob_token: None,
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
                    evidence_request: None,
                    evidence_response: None,
                });
                return;
            }
        }
    }

    for (pattern, description) in dangerous {
        if csp_lower.contains(pattern) {
            findings.push(ScanFinding {
                oob_token: None,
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
                evidence_request: None,
                evidence_response: None,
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
                    oob_token: None,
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
                    evidence_request: None,
                    evidence_response: None,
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
                    oob_token: None,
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
                    evidence_request: None,
                    evidence_response: None,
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
                oob_token: None,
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
                evidence: format!("{hdr}: {val} -- {desc}"),
                remediation: rule.remediation.clone(),
                references: rule.references.clone(),
                evidence_request: None,
                evidence_response: None,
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
                oob_token: None,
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
                evidence_request: None,
                evidence_response: None,
            });
            return;
        }
    }
}

fn check_cors_null_passive(page: &PageSnapshot, rule: &Rule, findings: &mut Vec<ScanFinding>) {
    let acao = header_value(&page.headers, "access-control-allow-origin").unwrap_or_default();
    if acao.trim().eq_ignore_ascii_case("null") {
        findings.push(ScanFinding {
            oob_token: None,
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
            evidence:
                "Access-Control-Allow-Origin: null -- sandboxed iframes can bypass CORS"
                    .to_string(),
            remediation: rule.remediation.clone(),
            references: rule.references.clone(),
            evidence_request: None,
            evidence_response: None,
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
            oob_token: None,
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
            evidence_request: None,
            evidence_response: None,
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
                oob_token: None,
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
                evidence_request: None,
                evidence_response: None,
            });
            return;
        }
    }
}

/// Sensitive-data patterns worth flagging wherever a response body echoes
/// them — API responses in particular, but this doesn't restrict itself to
/// `application/json` since HTML/JS bodies leak the same secrets. Each entry
/// is `(regex, description, confidence)`; confidence reflects how specific
/// the pattern is (an AWS key ID or a PEM header basically can't be a false
/// positive; a generic `apiKey: "..."` assignment often is one — plenty of
/// front-end code embeds a legitimately-public key like a Maps or Stripe
/// publishable key under that same name).
fn sensitive_data_patterns() -> Vec<(regex::Regex, &'static str, &'static str)> {
    vec![
        (
            regex::Regex::new(r"AKIA[0-9A-Z]{16}").expect("regex"),
            "AWS access key ID",
            "high",
        ),
        (
            regex::Regex::new(r"-----BEGIN (RSA |EC |DSA |OPENSSH |)PRIVATE KEY-----")
                .expect("regex"),
            "Private key material",
            "high",
        ),
        (
            regex::Regex::new(
                r#"(?i)(mongodb(\+srv)?|postgres(ql)?|mysql|redis)://[^\s'"]+:[^\s'"@/]+@[^\s'"]+"#,
            )
            .expect("regex"),
            "Database connection string with embedded credentials",
            "high",
        ),
        (
            regex::Regex::new(
                r#"(?i)(api[_-]?key|secret[_-]?key|access[_-]?token|client[_-]?secret)['"]?\s*[:=]\s*['"][A-Za-z0-9_\-]{20,}['"]"#,
            )
            .expect("regex"),
            "Possible API key/secret assignment",
            "medium",
        ),
    ]
}

/// First matching secret pattern in `text`, if any: `(description, confidence,
/// redacted_excerpt)`. Shared by the HTML/JS-bundle-body check below and the
/// runtime-signal (console/storage/network) check in `evaluate_runtime_signal_findings`
/// so both sources use one regex list, not two copies that could drift.
fn find_secret_in_text(text: &str) -> Option<(&'static str, &'static str, String)> {
    for (pattern, description, confidence) in sensitive_data_patterns() {
        let Some(mat) = pattern.find(text) else {
            continue;
        };
        let matched = mat.as_str();
        let redacted = if matched.len() > 12 {
            format!("{}...{}", &matched[..6], &matched[matched.len() - 4..])
        } else {
            "[redacted]".to_string()
        };
        return Some((description, confidence, redacted));
    }
    None
}

fn check_sensitive_data_exposure(page: &PageSnapshot, rule: &Rule, findings: &mut Vec<ScanFinding>) {
    let Some((description, confidence, redacted)) = find_secret_in_text(&page.body) else {
        return;
    };

    findings.push(ScanFinding {
        oob_token: None,
        id: rule.id.clone(),
        title: rule.title.clone(),
        severity: rule.severity.clone(),
        confidence: confidence.to_string(),
        url: page.url.to_string(),
        parameter: None,
        location: "Response body".to_string(),
        evidence: format!("{description} found in response body: {redacted}"),
        remediation: rule.remediation.clone(),
        references: rule.references.clone(),
        evidence_request: None,
        evidence_response: None,
    });
}

/// A raw signal captured by the runtime-signals browser probe: console
/// output, an actual `localStorage`/`sessionStorage` value (the bare value,
/// not "key=value"), or a same-origin XHR/fetch response body -- content a
/// plain HTTP crawl never sees. See `scripts/browser-runtime-signals-probe.mjs`.
pub(super) struct RuntimeSignal {
    pub(super) url: String,
    pub(super) kind: String,
    pub(super) location: String,
    pub(super) text: String,
}

/// JWTs always start with a base64url-encoded `{"` header segment, which is
/// `eyJ` -- the same anchor widely used by secret-scanning tools (gitleaks,
/// trufflehog) for "does this look like a JWT" without a full base64 decode.
fn looks_like_jwt(value: &str) -> bool {
    regex::Regex::new(r"^eyJ[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+$")
        .map(|re| re.is_match(value.trim()))
        .unwrap_or(false)
}

fn runtime_signal_location_label(signal: &RuntimeSignal) -> String {
    match signal.kind.as_str() {
        "console" => format!("Browser {}", signal.location),
        "network" => "Network response (fetch/XHR)".to_string(),
        "storage" => format!("Runtime {}", signal.location),
        _ => signal.location.clone(),
    }
}

/// Runs the secret-pattern check (`RS-PASSIVE-SENSITIVE-DATA`) and, for
/// storage signals specifically, a JWT-shape check (`RS-PASSIVE-JWT-IN-STORAGE`)
/// against everything the runtime-signals browser probe captured. Both rules
/// already exist and already have taxonomy/impact text wired up in the
/// frontend; this just gives them a new, more accurate source (an actual
/// runtime read) alongside their existing HTML/JS-source-text based checks.
pub(super) fn evaluate_runtime_signal_findings(
    signals: &[RuntimeSignal],
    rules: &RuleSet,
) -> Vec<ScanFinding> {
    let sensitive_rule = rules
        .rules
        .iter()
        .find(|rule| rule.enabled && rule.check == "sensitive_data_exposure");
    let jwt_rule = rules
        .rules
        .iter()
        .find(|rule| rule.enabled && rule.check == "jwt_storage_detect");

    let mut findings = Vec::new();
    let mut seen = HashSet::new();

    for signal in signals {
        if let Some(rule) = sensitive_rule {
            if let Some((description, confidence, redacted)) = find_secret_in_text(&signal.text) {
                let label = runtime_signal_location_label(signal);
                if seen.insert(format!("secret|{}|{}", signal.url, signal.location)) {
                    findings.push(ScanFinding {
                        oob_token: None,
                        id: rule.id.clone(),
                        title: rule.title.clone(),
                        severity: rule.severity.clone(),
                        confidence: confidence.to_string(),
                        url: signal.url.clone(),
                        parameter: None,
                        location: label.clone(),
                        evidence: format!("{description} found in {}: {redacted}", label.to_lowercase()),
                        remediation: rule.remediation.clone(),
                        references: rule.references.clone(),
                        evidence_request: None,
                        evidence_response: None,
                    });
                }
            }
        }

        if signal.kind == "storage" {
            if let Some(rule) = jwt_rule {
                if looks_like_jwt(&signal.text)
                    && seen.insert(format!("jwt|{}|{}", signal.url, signal.location))
                {
                    findings.push(ScanFinding {
                        oob_token: None,
                        id: rule.id.clone(),
                        title: rule.title.clone(),
                        severity: rule.severity.clone(),
                        confidence: "high".to_string(),
                        url: signal.url.clone(),
                        parameter: None,
                        location: format!("Runtime {}", signal.location),
                        evidence: format!(
                            "Runtime read confirmed a JWT-shaped value stored in {}",
                            signal.location
                        ),
                        remediation: rule.remediation.clone(),
                        references: rule.references.clone(),
                        evidence_request: None,
                        evidence_response: None,
                    });
                }
            }
        }
    }

    findings
}

#[cfg(test)]
mod runtime_signal_tests {
    use super::{evaluate_runtime_signal_findings, looks_like_jwt, RuntimeSignal};
    use crate::rules::{Rule, RuleMode, RuleSet};
    use serde_json::Value;

    fn test_rules() -> RuleSet {
        RuleSet {
            name: "test".to_string(),
            version: "0".to_string(),
            rules: vec![
                Rule {
                    id: "RS-PASSIVE-SENSITIVE-DATA".to_string(),
                    title: "Sensitive Data Exposed in Response".to_string(),
                    enabled: true,
                    mode: RuleMode::Passive,
                    check: "sensitive_data_exposure".to_string(),
                    severity: "high".to_string(),
                    confidence: None,
                    params: Value::Null,
                    remediation: "Remove secrets from client-reachable content.".to_string(),
                    references: vec![],
                },
                Rule {
                    id: "RS-PASSIVE-JWT-IN-STORAGE".to_string(),
                    title: "JWT Stored in localStorage / sessionStorage".to_string(),
                    enabled: true,
                    mode: RuleMode::Passive,
                    check: "jwt_storage_detect".to_string(),
                    severity: "medium".to_string(),
                    confidence: None,
                    params: Value::Null,
                    remediation: "Prefer an HttpOnly cookie over Web Storage for tokens.".to_string(),
                    references: vec![],
                },
            ],
        }
    }

    #[test]
    fn recognizes_jwt_shaped_value() {
        let jwt = "eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxMjM0NTY3ODkwIn0.dozjgNryP4J3jVmNHl0w5N_XgL0n3I9PlFUP0THsR8U";
        assert!(looks_like_jwt(jwt));
    }

    #[test]
    fn does_not_flag_ordinary_value() {
        assert!(!looks_like_jwt("some-ordinary-session-id-12345"));
        assert!(!looks_like_jwt("true"));
    }

    #[test]
    fn console_secret_produces_sensitive_data_finding() {
        let rules = test_rules();
        let signals = vec![RuntimeSignal {
            url: "https://example.test/".to_string(),
            kind: "console".to_string(),
            location: "console.log".to_string(),
            text: "booted with key AKIAIOSFODNN7EXAMPLE".to_string(),
        }];
        let findings = evaluate_runtime_signal_findings(&signals, &rules);
        assert_eq!(findings.len(), 1);
        assert_eq!(findings[0].id, "RS-PASSIVE-SENSITIVE-DATA");
        assert_eq!(findings[0].location, "Browser console.log");
    }

    #[test]
    fn storage_jwt_produces_jwt_in_storage_finding() {
        let rules = test_rules();
        let signals = vec![RuntimeSignal {
            url: "https://example.test/".to_string(),
            kind: "storage".to_string(),
            location: "localStorage.access_token".to_string(),
            text: "eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxMjM0NTY3ODkwIn0.dozjgNryP4J3jVmNHl0w5N_XgL0n3I9PlFUP0THsR8U".to_string(),
        }];
        let findings = evaluate_runtime_signal_findings(&signals, &rules);
        assert_eq!(findings.len(), 1);
        assert_eq!(findings[0].id, "RS-PASSIVE-JWT-IN-STORAGE");
        assert_eq!(findings[0].location, "Runtime localStorage.access_token");
    }

    #[test]
    fn network_response_with_no_secret_produces_no_finding() {
        let rules = test_rules();
        let signals = vec![RuntimeSignal {
            url: "https://example.test/api/profile".to_string(),
            kind: "network".to_string(),
            location: "https://example.test/api/profile".to_string(),
            text: r#"{"name":"Jane","plan":"free"}"#.to_string(),
        }];
        assert!(evaluate_runtime_signal_findings(&signals, &rules).is_empty());
    }
}

#[cfg(test)]
mod sensitive_data_tests {
    use super::sensitive_data_patterns;

    fn matches_any(body: &str) -> Option<&'static str> {
        sensitive_data_patterns()
            .into_iter()
            .find(|(pattern, _, _)| pattern.is_match(body))
            .map(|(_, description, _)| description)
    }

    #[test]
    fn detects_aws_access_key_id() {
        assert_eq!(
            matches_any("config = { key: 'AKIAIOSFODNN7EXAMPLE' }"),
            Some("AWS access key ID")
        );
    }

    #[test]
    fn detects_private_key_block() {
        assert_eq!(
            matches_any("-----BEGIN RSA PRIVATE KEY-----\nMIIEow...\n-----END RSA PRIVATE KEY-----"),
            Some("Private key material")
        );
    }

    #[test]
    fn detects_credentialed_connection_string() {
        assert_eq!(
            matches_any(r#"{"db":"postgres://admin:hunter2@10.0.0.5:5432/prod"}"#),
            Some("Database connection string with embedded credentials")
        );
    }

    #[test]
    fn detects_generic_secret_assignment() {
        assert_eq!(
            matches_any(r#"const secretKey = "sk_live_51H8xyzABCDEFGHIJKLMN";"#),
            Some("Possible API key/secret assignment")
        );
    }

    #[test]
    fn does_not_flag_ordinary_prose() {
        assert_eq!(
            matches_any("Welcome to our API documentation. Contact support for a key."),
            None
        );
    }

    #[test]
    fn connection_string_without_credentials_does_not_match() {
        // postgres://host:5432/db has no user:pass@ segment, so it shouldn't
        // trip the "embedded credentials" pattern specifically.
        assert_eq!(matches_any("postgres://10.0.0.5:5432/prod"), None);
    }
}
