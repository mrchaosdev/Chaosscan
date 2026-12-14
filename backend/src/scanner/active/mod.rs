use std::{
    collections::{HashMap, HashSet},
    future::Future,
    time::Duration,
};

use anyhow::Result;
use futures::stream::{self, StreamExt};
use reqwest::{
    header::{HeaderMap, SET_COOKIE},
    redirect::Policy,
    Client, Method,
};
use tokio::time::timeout;
use url::Url;

use crate::rules::{Rule, RuleMode, RuleSet};

use super::{
    crawler::{is_csrf_token_name, should_crawl_url, FormProbe},
    evidence::{format_probe_request, format_probe_response, header_value, set_http_evidence},
    finding, response_text, sample,
    scope::same_origin,
    ScanFinding, ScanProgressEvent,
};

mod access;
mod api;
mod files;
mod injection;
mod surface;
mod tokens;
mod xss;

type QueryPairs = Vec<(String, String)>;
type ProbeCase = (Url, QueryPairs, String);

#[derive(Clone, Copy)]
struct RuleProbeContext<'a> {
    client: &'a Client,
    secondary_client: Option<&'a Client>,
    base_url: &'a Url,
    crawled_urls: &'a [Url],
    form_actions: &'a [Url],
    form_probes: &'a [FormProbe],
    max_body_bytes: usize,
    anonymous_client: Option<&'a Client>,
    oob_base_url: Option<&'a str>,
    baseline: Option<&'a ResponseBaseline>,
}

/// Snapshot of a response, used to recognize a target's catch-all/fallback
/// page so exposure-style checks don't mistake it for a real file or
/// service. Many modern single-page apps (Next.js, React/Vue Router, etc.)
/// return HTTP 200 with the *same* HTML shell for any path, real or not --
/// without this, `well_known_exposure`/`backup_file_probe`/`ssrf_probe`
/// (which all trust "200 + some matching text" as proof something real was
/// found) fire on every probed path on such a site. Confirmed live
/// 2026-07-10 against a real SPA target that returned 200 for
/// `/config.php.bak`, `/.htpasswd`, `/_profiler`, etc. -- all just the
/// homepage shell, and one "confirmed" SSRF finding whose evidence was
/// literally the homepage HTML matching generic words ("red", "index") in
/// the Elasticsearch signature list.
pub(super) struct ResponseBaseline {
    status: u16,
    content_type: String,
    body: String,
}

impl ResponseBaseline {
    /// Fetches a definitely-nonexistent path once per scan, to characterize
    /// what the target returns for something that cannot possibly be real.
    async fn fetch_404_probe(client: &Client, base_url: &Url) -> Option<Self> {
        let token = uuid::Uuid::new_v4().simple().to_string();
        let url = base_url
            .join(&format!("/chaos-baseline-probe-{token}.html"))
            .ok()?;
        Self::fetch_url(client, &url).await
    }

    /// Fetches `url` as-is, for use as a control response (e.g. the same
    /// crawled URL/params *without* an injected SSRF payload) rather than a
    /// synthetic nonexistent path.
    async fn fetch_url(client: &Client, url: &Url) -> Option<Self> {
        let resp = client.get(url.clone()).send().await.ok()?;
        let status = resp.status().as_u16();
        let content_type = header_value(resp.headers(), "content-type").unwrap_or_default();
        let body = resp.text().await.unwrap_or_default();
        Some(Self {
            status,
            content_type,
            body,
        })
    }
}

/// True when `(status, content_type, body)` looks like the same
/// fallback/control response as `baseline` -- same status, same
/// content-type family, similar length, and a matching leading chunk of
/// bytes. A real, distinct file or service response essentially never
/// satisfies all four by coincidence, so this only ever suppresses
/// responses that are actually the same templated page.
fn looks_like_baseline_response(
    status: u16,
    content_type: &str,
    body: &str,
    baseline: &ResponseBaseline,
) -> bool {
    if status != baseline.status {
        return false;
    }
    let ct = content_type.split(';').next().unwrap_or("").trim().to_lowercase();
    let base_ct = baseline
        .content_type
        .split(';')
        .next()
        .unwrap_or("")
        .trim()
        .to_lowercase();
    if ct != base_ct {
        return false;
    }
    if baseline.body.is_empty() {
        return body.is_empty();
    }
    let ratio = body.len() as f64 / baseline.body.len() as f64;
    if !(0.85..=1.15).contains(&ratio) {
        return false;
    }
    let prefix_len = 200.min(body.len()).min(baseline.body.len());
    body.as_bytes()[..prefix_len] == baseline.body.as_bytes()[..prefix_len]
}

pub(super) struct ActiveCheckContext<'a> {
    pub(super) client: &'a Client,
    /// A second account's session, present only when `secondaryLogin` was
    /// configured. Used by `cross_account_access_probe` to test whether a
    /// second, independent account can reach resources scoped to the
    /// primary one (horizontal privilege escalation / cross-account IDOR).
    pub(super) secondary_client: Option<&'a Client>,
    pub(super) base_url: &'a Url,
    pub(super) crawled_urls: &'a [Url],
    pub(super) form_actions: &'a [Url],
    pub(super) form_probes: &'a [FormProbe],
    pub(super) rules: &'a RuleSet,
    pub(super) max_body_bytes: usize,
    pub(super) active_rule_timeout_secs: u64,
    pub(super) pages_total: usize,
    /// A client with no session, present only when the scan is authenticated,
    /// so checks can tell protected content from public content.
    pub(super) anonymous_client: Option<&'a Client>,
    /// Base URL for out-of-band callback confirmation of blind SSRF/XXE/
    /// command-injection (see `crate::oob`). `None` when
    /// `RULESCAN_OOB_BASE_URL` isn't configured — the OOB-capable checks
    /// skip their extra probe variants entirely in that case.
    pub(super) oob_base_url: Option<&'a str>,
}

/// How many active rules run concurrently. Kept lower than the crawl's
/// concurrency (8) since each active rule can itself issue dozens of requests
/// against the target, so this bounds the worst-case simultaneous request burst.
const ACTIVE_CHECK_CONCURRENCY: usize = 4;

pub(super) async fn run_active_checks<F, Fut>(
    context: ActiveCheckContext<'_>,
    mut on_progress: F,
) -> Vec<ScanFinding>
where
    F: FnMut(ScanProgressEvent) -> Fut,
    Fut: Future<Output = ()>,
{
    let active_rules: Vec<&Rule> = context
        .rules
        .rules
        .iter()
        .filter(|rule| rule.enabled && rule.mode == RuleMode::Active)
        .collect();
    let total = active_rules.len();
    let timeout_secs = context.active_rule_timeout_secs.max(5);
    let mut findings = Vec::new();

    if total == 0 {
        return findings;
    }

    // Only pay for the extra request when a check that actually needs it is
    // enabled -- most scans run more than these three checks, but no reason
    // to fetch a baseline probe for e.g. a purely XSS/SQLi-focused rule set.
    let needs_baseline = active_rules.iter().any(|rule| {
        matches!(
            rule.check.as_str(),
            "well_known_exposure" | "backup_file_probe" | "ssrf_probe"
        )
    });
    let baseline = if needs_baseline {
        ResponseBaseline::fetch_404_probe(context.client, context.base_url).await
    } else {
        None
    };

    let probe_context = RuleProbeContext {
        client: context.client,
        secondary_client: context.secondary_client,
        base_url: context.base_url,
        crawled_urls: context.crawled_urls,
        form_actions: context.form_actions,
        form_probes: context.form_probes,
        max_body_bytes: context.max_body_bytes,
        anonymous_client: context.anonymous_client,
        oob_base_url: context.oob_base_url,
        baseline: baseline.as_ref(),
    };

    type ActiveRuleTask<'a> = futures::future::BoxFuture<
        'a,
        (
            String,
            String,
            std::result::Result<Vec<ScanFinding>, tokio::time::error::Elapsed>,
        ),
    >;

    // Built as an explicit Vec of boxed futures (rather than `.map(closure)`)
    // to sidestep an HRTB inference issue where a closure returning a future
    // that borrows its argument fails to type-check as generally as needed.
    let task_futures: Vec<ActiveRuleTask<'_>> = active_rules
        .into_iter()
        .map(|rule| {
            let check_name = rule.check.clone();
            let rule_title = rule.title.clone();
            Box::pin(async move {
                let result = timeout(
                    Duration::from_secs(timeout_secs),
                    run_active_rule(probe_context, rule),
                )
                .await;
                (check_name, rule_title, result)
            }) as futures::future::BoxFuture<'_, _>
        })
        .collect();

    let mut stream = stream::iter(task_futures).buffer_unordered(ACTIVE_CHECK_CONCURRENCY);

    let mut completed = 0usize;
    while let Some((check_name, rule_title, result)) = stream.next().await {
        completed += 1;
        let message = match result {
            Ok(mut rule_findings) => {
                findings.append(&mut rule_findings);
                format!("Active check {completed}/{total}: {check_name}")
            }
            Err(_) => {
                tracing::warn!(
                    check = %check_name,
                    rule = %rule_title,
                    timeout_secs,
                    "active check timed out"
                );
                format!(
                    "Active check {completed}/{total}: {check_name} timed out after {timeout_secs}s; its coverage is incomplete"
                )
            }
        };

        on_progress(ScanProgressEvent {
            phase: format!("active:{check_name}"),
            percent: active_rule_percent(completed, total),
            pages_seen: context.crawled_urls.len(),
            pages_total: context.pages_total,
            message,
        })
        .await;
    }

    findings
}

fn active_rule_percent(current: usize, total: usize) -> i32 {
    let total = total.max(1);
    (75 + (((current as f32 / total as f32) * 18.0).round() as i32)).clamp(75, 93)
}

async fn run_active_rule(ctx: RuleProbeContext<'_>, rule: &Rule) -> Vec<ScanFinding> {
    let RuleProbeContext {
        client,
        secondary_client,
        base_url,
        crawled_urls,
        form_actions,
        form_probes,
        max_body_bytes,
        anonymous_client,
        oob_base_url,
        baseline,
    } = ctx;

    match rule.check.as_str() {
        "well_known_exposure" => {
            surface::check_well_known_exposures(client, base_url, rule, max_body_bytes, baseline)
                .await
        }
        "robots_sensitive_paths" => surface::check_robots(client, base_url, rule, max_body_bytes)
            .await
            .into_iter()
            .collect(),
        "security_txt" => surface::check_security_txt(client, base_url, rule, max_body_bytes)
            .await
            .into_iter()
            .collect(),
        "http_method_probe" => surface::check_http_methods(client, base_url, rule).await,
        "cors_origin_reflect" => surface::check_cors_reflect(client, base_url, crawled_urls, rule)
            .await
            .into_iter()
            .collect(),
        "open_redirect_probe" => files::check_open_redirect(client, base_url, crawled_urls, rule)
            .await
            .into_iter()
            .collect(),
        "sql_error_probe" => {
            injection::check_sql_error_probe(client, base_url, crawled_urls, rule, max_body_bytes)
                .await
        }
        "reflected_xss_probe" => {
            xss::check_reflected_xss(
                client,
                base_url,
                crawled_urls,
                form_probes,
                rule,
                max_body_bytes,
            )
            .await
        }
        "path_traversal_probe" => {
            files::check_path_traversal(client, base_url, crawled_urls, rule, max_body_bytes).await
        }
        "ssrf_probe" => {
            files::check_ssrf(
                client,
                base_url,
                crawled_urls,
                rule,
                max_body_bytes,
                oob_base_url,
                baseline,
            )
            .await
        }
        "xxe_probe" => {
            files::check_xxe(
                client,
                base_url,
                crawled_urls,
                rule,
                max_body_bytes,
                oob_base_url,
            )
            .await
        }
        "idor_probe" => {
            access::check_idor(client, anonymous_client, crawled_urls, rule, max_body_bytes).await
        }
        "rate_limit_probe" => {
            access::check_rate_limiting(client, base_url, crawled_urls, rule).await
        }
        "cmd_injection_probe" => {
            injection::check_cmd_injection(
                client,
                base_url,
                crawled_urls,
                rule,
                max_body_bytes,
                oob_base_url,
            )
            .await
        }
        "ssti_probe" => {
            injection::check_ssti(client, base_url, crawled_urls, rule, max_body_bytes).await
        }
        "stored_xss_probe" => {
            xss::check_stored_xss(
                client,
                base_url,
                crawled_urls,
                form_actions,
                rule,
                max_body_bytes,
            )
            .await
        }
        "jwt_weak_probe" => {
            tokens::check_jwt_weak(client, base_url, crawled_urls, rule, max_body_bytes).await
        }
        "graphql_probe" => api::check_graphql(client, base_url, rule, max_body_bytes).await,
        "openapi_schema_probe" => {
            api::check_openapi_schema(client, base_url, rule, max_body_bytes).await
        }
        "backup_file_probe" => {
            surface::check_backup_files(client, base_url, rule, max_body_bytes, baseline).await
        }
        "nosql_inject_probe" => {
            injection::check_nosql_inject(client, base_url, crawled_urls, rule, max_body_bytes)
                .await
        }
        "crlf_inject_probe" => {
            injection::check_crlf_inject(client, base_url, crawled_urls, rule).await
        }
        "host_header_inject_probe" => {
            injection::check_host_header_inject(client, base_url, rule, max_body_bytes).await
        }
        "ssi_inject_probe" => {
            injection::check_ssi_inject(client, base_url, crawled_urls, rule, max_body_bytes).await
        }
        "ldap_inject_probe" => {
            injection::check_ldap_inject(client, base_url, crawled_urls, rule, max_body_bytes).await
        }
        "default_creds_probe" => {
            access::check_default_creds(client, base_url, rule, max_body_bytes).await
        }
        "el_inject_probe" => {
            injection::check_el_inject(client, base_url, crawled_urls, rule, max_body_bytes).await
        }
        "cors_null_probe" => {
            surface::check_cors_null_active(client, base_url, crawled_urls, rule).await
        }
        "verb_tamper_probe" => {
            access::check_verb_tamper(client, base_url, crawled_urls, rule).await
        }
        "file_upload_probe" => {
            files::check_file_upload(
                client,
                base_url,
                crawled_urls,
                form_actions,
                rule,
                max_body_bytes,
            )
            .await
        }
        "prototype_pollution_probe" => {
            injection::check_prototype_pollution(
                client,
                base_url,
                crawled_urls,
                rule,
                max_body_bytes,
            )
            .await
        }
        "http_smuggling_probe" => surface::check_http_smuggling(client, base_url, rule).await,
        "path_auth_bypass_probe" => {
            access::check_path_auth_bypass(client, base_url, rule, max_body_bytes).await
        }
        "mass_assignment_probe" => {
            access::check_mass_assignment(
                client,
                base_url,
                crawled_urls,
                form_actions,
                rule,
                max_body_bytes,
            )
            .await
        }
        "jwt_role_tamper_probe" => {
            tokens::check_jwt_role_tamper(client, base_url, crawled_urls, rule, max_body_bytes)
                .await
        }
        "cross_account_access_probe" => match secondary_client {
            Some(secondary) => {
                access::check_cross_account_access(
                    client,
                    secondary,
                    crawled_urls,
                    rule,
                    max_body_bytes,
                )
                .await
            }
            None => vec![],
        },
        // DOM XSS is mode:active (so it shows/toggles as an active rule) but
        // is run as a dedicated browser phase in scan_target_with_progress,
        // not here — a per-rule timeout would kill a headless-browser pass.
        "dom_xss_probe" => vec![],
        _ => vec![],
    }
}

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

fn append_common_param_cases(
    cases: &mut Vec<ProbeCase>,
    base_url: &Url,
    crawled_urls: &[Url],
    params: &[&str],
    max_route_pages: usize,
    max_params_per_page: usize,
) {
    let mut seen_routes = HashSet::new();
    for url in crawled_urls {
        if cases.len() >= 120 || seen_routes.len() >= max_route_pages {
            break;
        }
        if !is_likely_dynamic_probe_target(url, base_url) {
            continue;
        }
        let mut clean_url = url.clone();
        clean_url.set_query(None);
        clean_url.set_fragment(None);
        if !seen_routes.insert(clean_url.to_string()) {
            continue;
        }
        for param in params.iter().take(max_params_per_page) {
            cases.push((clean_url.clone(), vec![], (*param).to_string()));
        }
    }

    for param in params {
        cases.push((base_url.clone(), vec![], (*param).to_string()));
    }

    dedupe_probe_cases(cases);
}

fn is_likely_dynamic_probe_target(url: &Url, base_url: &Url) -> bool {
    if !same_origin(url, base_url) || !should_crawl_url(url) {
        return false;
    }
    let path = url.path().trim_end_matches('/').to_lowercase();
    if path.is_empty() || path == base_url.path().trim_end_matches('/').to_lowercase() {
        return false;
    }
    if path.contains('.') && !path.ends_with(".php") && !path.ends_with(".aspx") {
        return false;
    }
    let dynamic_words = [
        "api", "search", "find", "query", "filter", "product", "item", "user", "account",
        "profile", "order", "cart", "checkout", "admin", "login", "auth", "callback", "redirect",
        "download", "file", "view", "page", "article", "post", "category",
    ];
    dynamic_words.iter().any(|word| path.contains(word)) || url.query().is_some()
}

fn dedupe_probe_cases(cases: &mut Vec<ProbeCase>) {
    let mut seen = HashSet::new();
    cases.retain(|(url, pairs, key)| {
        let pairs_key = pairs
            .iter()
            .map(|(k, v)| format!("{k}={v}"))
            .collect::<Vec<_>>()
            .join("&");
        seen.insert(format!("{}|{}|{}", url, pairs_key, key))
    });
}

fn bytes_prefix_match(s: &str, prefix: &[u8]) -> bool {
    s.as_bytes().starts_with(prefix)
}

#[cfg(test)]
mod baseline_response_tests {
    use super::*;

    fn shell(body: &str) -> ResponseBaseline {
        ResponseBaseline {
            status: 200,
            content_type: "text/html; charset=utf-8".to_string(),
            body: body.to_string(),
        }
    }

    #[test]
    fn identical_response_looks_like_baseline() {
        let baseline = shell("<!DOCTYPE html><html><head><title>Lumens</title></head><body>app shell</body></html>");
        assert!(looks_like_baseline_response(
            200,
            "text/html; charset=utf-8",
            "<!DOCTYPE html><html><head><title>Lumens</title></head><body>app shell</body></html>",
            &baseline,
        ));
    }

    #[test]
    fn near_identical_response_with_dynamic_suffix_still_looks_like_baseline() {
        // Real SPA shells are several KB, with any dynamic bit (nonce, build
        // hash) usually well past the first 200 bytes of boilerplate
        // doctype/head/meta markup -- the leading-prefix + length-ratio
        // comparison should tolerate that kind of difference.
        let prefix = "<!DOCTYPE html><html><head><meta charset=\"utf-8\"><title>Lumens</title>\
<meta name=\"description\" content=\"Data analysis and synthesised competitive intelligence platform for teams\">\
<link rel=\"stylesheet\" href=\"/assets/app.css\"></head><body><div id=\"root\">app shell content here</div>";
        let baseline = shell(&format!("{prefix}<script>window.__NONCE__='aaa111'</script></body></html>"));
        let probe = format!("{prefix}<script>window.__NONCE__='bbb222'</script></body></html>");
        assert!(looks_like_baseline_response(
            200,
            "text/html; charset=utf-8",
            &probe,
            &baseline,
        ));
    }

    #[test]
    fn genuinely_different_file_does_not_look_like_baseline() {
        let baseline = shell("<!DOCTYPE html><html><head><title>Lumens</title></head><body>app shell</body></html>");
        assert!(!looks_like_baseline_response(
            200,
            "text/plain",
            "DB_PASSWORD=hunter2\nDB_HOST=127.0.0.1\n",
            &baseline,
        ));
    }

    #[test]
    fn different_status_does_not_look_like_baseline() {
        let baseline = shell("<!DOCTYPE html><html><body>app shell</body></html>");
        assert!(!looks_like_baseline_response(
            403,
            "text/html; charset=utf-8",
            "<!DOCTYPE html><html><body>app shell</body></html>",
            &baseline,
        ));
    }

    #[test]
    fn different_content_type_does_not_look_like_baseline() {
        let baseline = shell("<!DOCTYPE html><html><body>app shell</body></html>");
        assert!(!looks_like_baseline_response(
            200,
            "application/zip",
            "<!DOCTYPE html><html><body>app shell</body></html>",
            &baseline,
        ));
    }

    #[test]
    fn well_behaved_site_baseline_never_suppresses_real_exposure() {
        // A site that correctly 404s on unknown paths yields a baseline
        // whose status won't match a real 200 exposure response, so the
        // gate never fires -- confirms the fix is a no-op on well-behaved
        // targets, not just effective on SPA-shell targets.
        let baseline = ResponseBaseline {
            status: 404,
            content_type: "text/html".to_string(),
            body: "Not Found".to_string(),
        };
        assert!(!looks_like_baseline_response(
            200,
            "text/plain",
            "DB_PASSWORD=hunter2\n",
            &baseline,
        ));
    }
}
