use std::{collections::HashSet, time::Duration};

use anyhow::{Context, Result};
use reqwest::{header::HeaderMap, Client};
use scraper::{Html, Selector};
use tokio::time::sleep;
use url::Url;

use super::{budget::RequestBudget, scope::same_origin};

#[derive(Clone, Debug)]
pub(super) struct PageSnapshot {
    pub(super) url: Url,
    pub(super) status: u16,
    pub(super) headers: HeaderMap,
    pub(super) body: String,
    pub(super) title: String,
    pub(super) links: usize,
    pub(super) forms: Vec<FormSummary>,
    pub(super) assets: Vec<String>,
}

#[derive(Clone, Debug)]
pub(super) struct FormSummary {
    pub(super) method: String,
    pub(super) action: String,
    pub(super) input_names: Vec<String>,
    pub(super) has_password: bool,
    pub(super) has_csrf_token: bool,
}

#[derive(Clone, Debug)]
pub(super) struct FormProbe {
    pub(super) method: String,
    pub(super) action_url: Url,
    pub(super) input_names: Vec<String>,
}

pub(super) async fn fetch_page(
    client: &Client,
    url: Url,
    max_body_bytes: usize,
    budget: &RequestBudget,
) -> Result<PageSnapshot> {
    let mut last_error: Option<anyhow::Error> = None;
    let response = {
        let mut selected = None;
        for attempt in 0..2 {
            if !budget.try_reserve(&url) {
                last_error = Some(anyhow::anyhow!(
                    "scan crawl request budget exhausted; skipping {url}"
                ));
                break;
            }
            match client.get(url.clone()).send().await {
                Ok(response) => {
                    let status = response.status();
                    if attempt == 0 && matches!(status.as_u16(), 429 | 500 | 502 | 503 | 504) {
                        sleep(Duration::from_millis(350)).await;
                        continue;
                    }
                    selected = Some(response);
                    break;
                }
                Err(error) => {
                    last_error = Some(error.into());
                    if attempt == 0 {
                        sleep(Duration::from_millis(250)).await;
                    }
                }
            }
        }
        selected
    }
    .ok_or_else(|| last_error.unwrap_or_else(|| anyhow::anyhow!("request failed for {url}")))?;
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
        let mut input_names = Vec::new();
        let mut has_password = false;
        let mut has_csrf_token = false;

        for input in form.select(&input_selector) {
            let input_type = input.value().attr("type").unwrap_or("text").to_lowercase();
            let name = input.value().attr("name").unwrap_or("").to_lowercase();
            let id = input.value().attr("id").unwrap_or("").to_lowercase();
            has_password |= input_type == "password";
            has_csrf_token |= is_csrf_token_name(&name) || is_csrf_token_name(&id);
            if !name.is_empty()
                && !matches!(
                    input_type.as_str(),
                    "submit" | "button" | "reset" | "file" | "image"
                )
            {
                input_names.push(name);
            }
        }
        input_names.sort();
        input_names.dedup();

        forms.push(FormSummary {
            method,
            action,
            input_names,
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

pub(super) fn is_csrf_token_name(value: &str) -> bool {
    value.contains("csrf")
        || value.contains("_token")
        || value.contains("authenticity")
        || value.contains("requestverificationtoken")
}

pub(super) async fn discover_seed_urls(
    client: &Client,
    base_url: &Url,
    include_sensitive_robot_paths: bool,
    max_body_bytes: usize,
    budget: &RequestBudget,
) -> Vec<Url> {
    let mut discovered = Vec::new();
    let mut sitemap_urls = Vec::new();

    let mut robots_url = base_url.clone();
    robots_url.set_path("/robots.txt");
    robots_url.set_query(None);
    if budget.try_reserve(&robots_url) {
        if let Ok(resp) = client.get(robots_url).send().await {
            if resp.status().is_success() {
                if let Ok(bytes) = resp.bytes().await {
                    let cap = bytes.len().min(max_body_bytes.min(256_000));
                    let body = String::from_utf8_lossy(&bytes[..cap]);
                    for line in body.lines() {
                        let trimmed = line.trim();
                        let lower = trimmed.to_lowercase();
                        if lower.starts_with("sitemap:") {
                            let raw = trimmed.split_once(':').map(|(_, v)| v.trim()).unwrap_or("");
                            if let Ok(url) = Url::parse(raw) {
                                if same_origin(&url, base_url) {
                                    sitemap_urls.push(url);
                                }
                            }
                        } else if include_sensitive_robot_paths
                            && (lower.starts_with("allow:") || lower.starts_with("disallow:"))
                        {
                            let raw = trimmed.split_once(':').map(|(_, v)| v.trim()).unwrap_or("");
                            if is_robot_path_candidate(raw) {
                                if let Ok(url) = base_url.join(raw) {
                                    if same_origin(&url, base_url) && should_crawl_url(&url) {
                                        discovered.push(normalize_url(url));
                                    }
                                }
                            }
                        }
                    }
                }
            }
        }
    }

    let mut default_sitemap = base_url.clone();
    default_sitemap.set_path("/sitemap.xml");
    default_sitemap.set_query(None);
    sitemap_urls.push(default_sitemap);
    sitemap_urls.truncate(8);

    for sitemap_url in sitemap_urls {
        if !budget.try_reserve(&sitemap_url) {
            break;
        }
        if let Ok(resp) = client.get(sitemap_url).send().await {
            if !resp.status().is_success() {
                continue;
            }
            let Ok(bytes) = resp.bytes().await else {
                continue;
            };
            let cap = bytes.len().min(max_body_bytes.min(1_000_000));
            let body = String::from_utf8_lossy(&bytes[..cap]);
            for url in discover_sitemap_locations(&body, base_url) {
                discovered.push(url);
                if discovered.len() >= 100 {
                    return dedupe_urls(discovered);
                }
            }
        }
    }

    discovered.extend(discover_api_schema_urls(client, base_url, max_body_bytes, budget).await);

    dedupe_urls(discovered)
}

fn is_robot_path_candidate(value: &str) -> bool {
    let value = value.trim();
    value.starts_with('/')
        && !value.contains('*')
        && !value.contains('$')
        && value.len() > 1
        && value.len() < 256
}

fn discover_sitemap_locations(body: &str, base_url: &Url) -> Vec<Url> {
    let mut urls = Vec::new();
    let loc_regex = regex::Regex::new(r"(?is)<loc>\s*([^<\s]+)\s*</loc>").expect("valid regex");
    for captures in loc_regex.captures_iter(body) {
        let Some(raw) = captures.get(1).map(|m| html_unescape(m.as_str())) else {
            continue;
        };
        if let Ok(url) = Url::parse(&raw) {
            let url = normalize_url(url);
            if same_origin(&url, base_url) && should_crawl_url(&url) {
                urls.push(url);
            }
        }
    }
    urls
}

async fn discover_api_schema_urls(
    client: &Client,
    base_url: &Url,
    max_body_bytes: usize,
    budget: &RequestBudget,
) -> Vec<Url> {
    let schema_paths = [
        "/openapi.json",
        "/swagger.json",
        "/api-docs",
        "/api/docs",
        "/v3/api-docs",
        "/swagger/v1/swagger.json",
    ];
    let mut urls = Vec::new();

    for path in schema_paths {
        let Ok(schema_url) = base_url.join(path) else {
            continue;
        };
        if !budget.try_reserve(&schema_url) {
            break;
        }
        let Ok(resp) = client.get(schema_url).send().await else {
            continue;
        };
        if !resp.status().is_success() {
            continue;
        }
        let Ok(bytes) = resp.bytes().await else {
            continue;
        };
        let cap = bytes.len().min(max_body_bytes.min(1_500_000));
        let Ok(value) = serde_json::from_slice::<serde_json::Value>(&bytes[..cap]) else {
            continue;
        };
        let Some(paths) = value.get("paths").and_then(|v| v.as_object()) else {
            continue;
        };

        for raw_path in paths.keys().take(250) {
            let candidate_path = materialize_api_path_template(raw_path);
            if let Ok(url) = base_url.join(&candidate_path) {
                let url = normalize_url(url);
                if same_origin(&url, base_url) && should_crawl_url(&url) {
                    urls.push(url);
                }
            }
        }
    }

    dedupe_urls(urls)
}

fn materialize_api_path_template(path: &str) -> String {
    let mut output = path.trim().to_string();
    let braced = regex::Regex::new(r"\{[^}/]+\}").expect("valid regex");
    output = braced.replace_all(&output, "1").to_string();
    let colon = regex::Regex::new(r":([A-Za-z_][A-Za-z0-9_]*)").expect("valid regex");
    output = colon.replace_all(&output, "1").to_string();
    if output.starts_with('/') {
        output
    } else {
        format!("/{output}")
    }
}

pub(super) fn discover_same_origin_links(body: &str, page_url: &Url, base_url: &Url) -> Vec<Url> {
    let document = Html::parse_document(body);
    let selector = Selector::parse("a[href]").expect("valid selector");
    let mut links = Vec::new();

    for node in document.select(&selector) {
        let Some(raw_href) = node.value().attr("href") else {
            continue;
        };
        let Ok(href) = page_url.join(raw_href) else {
            continue;
        };
        let href = normalize_url(href);
        if same_origin(&href, base_url) && should_crawl_url(&href) {
            links.push(href);
        }
    }

    links
}

pub(super) fn discover_form_action_urls(page: &PageSnapshot, base_url: &Url) -> Vec<Url> {
    let mut urls = Vec::new();

    for form in &page.forms {
        if form.action.trim().is_empty() {
            continue;
        }
        let Ok(action_url) = page.url.join(&form.action) else {
            continue;
        };
        let action_url = normalize_url(action_url);
        if same_origin(&action_url, base_url) && should_crawl_url(&action_url) {
            urls.push(action_url);
        }
    }

    dedupe_urls(urls)
}

pub(super) fn discover_embedded_routes(body: &str, page_url: &Url, base_url: &Url) -> Vec<Url> {
    let mut urls = Vec::new();
    let route_regex =
        regex::Regex::new(r#"[\"'`]((?:https?://[^\"'`\s<>]+)|(?:/[A-Za-z0-9._~!$&()*+,;=:@%/-]+(?:\?[^\"'`\s<>]*)?)|(?:(?:\./|\../)?(?:api|v[0-9]+|admin|auth|login|signin|signup|users?|accounts?|customers?|orders?|invoices?|dashboard|settings|graphql|gql)[A-Za-z0-9._~!$&()*+,;=:@%/?#-]*))[\"'`]"#)
            .expect("valid regex");

    for captures in route_regex.captures_iter(body) {
        let Some(raw) = captures.get(1).map(|m| html_unescape(m.as_str())) else {
            continue;
        };
        if !raw.starts_with('/') && !raw.starts_with("http") && !is_route_like_relative(&raw) {
            continue;
        }
        if let Some(url) = resolve_discovered_url(&raw, page_url, base_url) {
            urls.push(url);
            if urls.len() >= 80 {
                break;
            }
        }
    }

    dedupe_urls(urls)
}

fn is_route_like_relative(value: &str) -> bool {
    let trimmed = value.trim_start_matches("./").trim_start_matches("../");
    let Some(first) = trimmed.split(['/', '?', '#']).next() else {
        return false;
    };
    matches!(
        first.to_ascii_lowercase().as_str(),
        "api"
            | "admin"
            | "auth"
            | "login"
            | "signin"
            | "signup"
            | "user"
            | "users"
            | "account"
            | "accounts"
            | "customer"
            | "customers"
            | "order"
            | "orders"
            | "invoice"
            | "invoices"
            | "dashboard"
            | "settings"
            | "graphql"
            | "gql"
    ) || first.len() > 1
        && first.starts_with('v')
        && first[1..].chars().all(|ch| ch.is_ascii_digit())
}

pub(super) async fn discover_asset_routes(
    client: &Client,
    page: &PageSnapshot,
    base_url: &Url,
    seen_assets: &mut HashSet<String>,
    max_body_bytes: usize,
    budget: &RequestBudget,
) -> (Vec<Url>, Vec<(Url, String)>) {
    let mut urls = Vec::new();
    let mut fetched = 0;
    // Every JS body fetched here is handed back to the caller too, so
    // passive checks (secrets, JWT-in-storage) can run against it -- see
    // `passive::evaluate_passive_rules_for_asset`. Without this, bundled
    // client-side JS (everything under `/_next/static/`, `/assets/`, etc.)
    // was fetched here purely for route-mining and then discarded.
    let mut fetched_assets = Vec::new();

    for asset in &page.assets {
        if fetched >= 4 {
            break;
        }
        let Ok(asset_url) = Url::parse(asset) else {
            continue;
        };
        let asset_url = normalize_url(asset_url);
        if !same_origin(&asset_url, base_url) || !is_javascript_asset(&asset_url) {
            continue;
        }
        let asset_key = asset_url.to_string();
        if !seen_assets.insert(asset_key) {
            continue;
        }
        if !budget.try_reserve(&asset_url) {
            break;
        }
        fetched += 1;

        let Ok(resp) = client.get(asset_url.clone()).send().await else {
            continue;
        };
        if !resp.status().is_success() {
            continue;
        }
        let Ok(bytes) = resp.bytes().await else {
            continue;
        };
        let cap = bytes.len().min(max_body_bytes.min(512_000));
        let body = String::from_utf8_lossy(&bytes[..cap]).into_owned();
        urls.extend(discover_embedded_routes(&body, &asset_url, base_url));
        fetched_assets.push((asset_url, body));
        if urls.len() >= 120 {
            break;
        }
    }

    (dedupe_urls(urls), fetched_assets)
}

fn resolve_discovered_url(raw: &str, page_url: &Url, base_url: &Url) -> Option<Url> {
    let raw = raw.trim();
    if raw.len() < 2
        || raw.starts_with("//")
        || raw.starts_with("data:")
        || raw.starts_with("mailto:")
    {
        return None;
    }
    let Ok(url) = (if raw.starts_with("http://") || raw.starts_with("https://") {
        Url::parse(raw)
    } else {
        page_url.join(raw)
    }) else {
        return None;
    };
    let url = normalize_url(url);
    if same_origin(&url, base_url) && should_crawl_url(&url) {
        Some(url)
    } else {
        None
    }
}

pub(super) fn should_crawl_url(url: &Url) -> bool {
    matches!(url.scheme(), "http" | "https")
        && !is_static_asset_path(url.path())
        && !url.path().contains("/_next/static/")
        && !url.path().contains("/static/")
        && !url.path().contains("/assets/")
}

fn is_static_asset_path(path: &str) -> bool {
    let lower = path.to_lowercase();
    let Some(ext) = lower.rsplit('.').next() else {
        return false;
    };
    matches!(
        ext,
        "css"
            | "js"
            | "mjs"
            | "map"
            | "png"
            | "jpg"
            | "jpeg"
            | "gif"
            | "webp"
            | "avif"
            | "svg"
            | "ico"
            | "woff"
            | "woff2"
            | "ttf"
            | "eot"
            | "mp4"
            | "webm"
            | "mp3"
            | "pdf"
            | "zip"
            | "gz"
            | "br"
    )
}

fn is_javascript_asset(url: &Url) -> bool {
    let path = url.path().to_lowercase();
    path.ends_with(".js") || path.ends_with(".mjs")
}

fn html_unescape(value: &str) -> String {
    value
        .replace("&amp;", "&")
        .replace("&lt;", "<")
        .replace("&gt;", ">")
        .replace("&quot;", "\"")
        .replace("&#39;", "'")
}

fn dedupe_urls(urls: Vec<Url>) -> Vec<Url> {
    let mut seen = HashSet::new();
    urls.into_iter()
        .filter(|url| seen.insert(url.to_string()))
        .collect()
}

/// Canonicalizes a crawl-discovered URL so equivalent-but-differently-written
/// variants collapse into one dedupe key instead of each independently
/// consuming crawl/page budget: strips the fragment, collapses duplicate path
/// separators (a common artifact of naive relative-link joining), and puts
/// query parameters in a stable sorted order (the same parameter set in a
/// different order is the same request to virtually every web server). Does
/// not touch trailing slashes, since `/foo` and `/foo/` can legitimately be
/// different resources and collapsing them risks silently skipping a path a
/// security scan should have covered.
pub(super) fn normalize_url(mut url: Url) -> Url {
    url.set_fragment(None);

    let collapsed_path = collapse_duplicate_slashes(url.path());
    if collapsed_path != url.path() {
        url.set_path(&collapsed_path);
    }

    if url.query().is_some() {
        let mut pairs: Vec<(String, String)> = url
            .query_pairs()
            .map(|(k, v)| (k.into_owned(), v.into_owned()))
            .collect();
        pairs.sort();
        let mut serializer = url::form_urlencoded::Serializer::new(String::new());
        for (key, value) in &pairs {
            serializer.append_pair(key, value);
        }
        let normalized_query = serializer.finish();
        url.set_query(if normalized_query.is_empty() {
            None
        } else {
            Some(&normalized_query)
        });
    }

    url
}

fn collapse_duplicate_slashes(path: &str) -> String {
    let mut out = String::with_capacity(path.len());
    let mut prev_slash = false;
    for ch in path.chars() {
        if ch == '/' {
            if prev_slash {
                continue;
            }
            prev_slash = true;
        } else {
            prev_slash = false;
        }
        out.push(ch);
    }
    if out.is_empty() {
        "/".to_string()
    } else {
        out
    }
}

#[cfg(test)]
mod normalize_url_tests {
    use super::*;

    #[test]
    fn strips_fragment() {
        let url = Url::parse("https://example.com/page#section").unwrap();
        assert_eq!(normalize_url(url).as_str(), "https://example.com/page");
    }

    #[test]
    fn collapses_duplicate_path_slashes() {
        let url = Url::parse("https://example.com/foo//bar///baz").unwrap();
        assert_eq!(
            normalize_url(url).as_str(),
            "https://example.com/foo/bar/baz"
        );
    }

    #[test]
    fn sorts_query_parameters_so_reordered_variants_dedupe() {
        let a = normalize_url(Url::parse("https://example.com/search?b=2&a=1").unwrap());
        let b = normalize_url(Url::parse("https://example.com/search?a=1&b=2").unwrap());
        assert_eq!(a, b);
        assert_eq!(a.query(), Some("a=1&b=2"));
    }

    #[test]
    fn preserves_repeated_query_keys_and_their_values() {
        let url = Url::parse("https://example.com/list?tag=b&tag=a").unwrap();
        let normalized = normalize_url(url);
        assert_eq!(normalized.query(), Some("tag=a&tag=b"));
    }

    #[test]
    fn does_not_collapse_trailing_slash_variants() {
        let with_slash = normalize_url(Url::parse("https://example.com/foo/").unwrap());
        let without_slash = normalize_url(Url::parse("https://example.com/foo").unwrap());
        assert_ne!(with_slash, without_slash, "trailing-slash resources may legitimately differ; canonicalization must not merge them");
    }

    #[test]
    fn leaves_urls_without_query_or_duplicate_slashes_unchanged() {
        let url = Url::parse("https://example.com/plain/path").unwrap();
        assert_eq!(normalize_url(url.clone()), url);
    }

    #[test]
    fn discovers_route_like_relative_strings_in_embedded_javascript() {
        let base = Url::parse("https://example.com/app/page").unwrap();
        let routes = discover_embedded_routes(
            r#"<script>fetch("api/v1/orders?status=open"); window.location = `../admin/users`;</script>"#,
            &base,
            &Url::parse("https://example.com/").unwrap(),
        );
        let rendered = routes.iter().map(Url::as_str).collect::<Vec<_>>();
        assert!(rendered.contains(&"https://example.com/app/api/v1/orders?status=open"));
        assert!(rendered.contains(&"https://example.com/admin/users"));
    }

    #[test]
    fn discovers_form_actions_as_crawl_candidates() {
        let page_url = Url::parse("https://example.com/app/profile").unwrap();
        let (title, links, forms, assets) = inspect_html(
            r#"<title>T</title><form action="/account/settings" method="post"><input name="email"></form>"#,
            &page_url,
        );
        let page = PageSnapshot {
            url: page_url,
            status: 200,
            headers: HeaderMap::new(),
            body: String::new(),
            title,
            links,
            forms,
            assets,
        };
        let routes = discover_form_action_urls(&page, &Url::parse("https://example.com/").unwrap());
        assert_eq!(routes[0].as_str(), "https://example.com/account/settings");
    }
}
