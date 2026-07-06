use std::{collections::HashSet, time::Duration};

use anyhow::{Context, Result};
use reqwest::{header::HeaderMap, Client};
use scraper::{Html, Selector};
use tokio::time::sleep;
use url::Url;

use super::scope::same_origin;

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
) -> Result<PageSnapshot> {
    let mut last_error: Option<anyhow::Error> = None;
    let response = {
        let mut selected = None;
        for attempt in 0..2 {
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
) -> Vec<Url> {
    let mut discovered = Vec::new();
    let mut sitemap_urls = Vec::new();

    let mut robots_url = base_url.clone();
    robots_url.set_path("/robots.txt");
    robots_url.set_query(None);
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

    let mut default_sitemap = base_url.clone();
    default_sitemap.set_path("/sitemap.xml");
    default_sitemap.set_query(None);
    sitemap_urls.push(default_sitemap);
    sitemap_urls.truncate(8);

    for sitemap_url in sitemap_urls {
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

    discovered.extend(discover_api_schema_urls(client, base_url, max_body_bytes).await);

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
        if let Ok(mut url) = Url::parse(&raw) {
            url.set_fragment(None);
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
            if let Ok(mut url) = base_url.join(&candidate_path) {
                url.set_fragment(None);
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
        let Ok(mut href) = page_url.join(raw_href) else {
            continue;
        };
        href.set_fragment(None);
        if same_origin(&href, base_url) && should_crawl_url(&href) {
            links.push(href);
        }
    }

    links
}

pub(super) fn discover_embedded_routes(body: &str, page_url: &Url, base_url: &Url) -> Vec<Url> {
    let mut urls = Vec::new();
    let route_regex =
        regex::Regex::new(r#"[\"']((?:https?://[^\"'\s<>]+)|(?:/[A-Za-z0-9._~!$&()*+,;=:@%/-]+(?:\?[^\"'\s<>]*)?))[\"']"#)
            .expect("valid regex");

    for captures in route_regex.captures_iter(body) {
        let Some(raw) = captures.get(1).map(|m| html_unescape(m.as_str())) else {
            continue;
        };
        if let Some(url) = resolve_discovered_url(&raw, page_url, base_url) {
            urls.push(url);
            if urls.len() >= 80 {
                break;
            }
        }
    }

    dedupe_urls(urls)
}

pub(super) async fn discover_asset_routes(
    client: &Client,
    page: &PageSnapshot,
    base_url: &Url,
    seen_assets: &mut HashSet<String>,
    max_body_bytes: usize,
) -> Vec<Url> {
    let mut urls = Vec::new();
    let mut fetched = 0;

    for asset in &page.assets {
        if fetched >= 4 {
            break;
        }
        let Ok(asset_url) = Url::parse(asset) else {
            continue;
        };
        if !same_origin(&asset_url, base_url) || !is_javascript_asset(&asset_url) {
            continue;
        }
        let asset_key = asset_url.to_string();
        if !seen_assets.insert(asset_key) {
            continue;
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
        let body = String::from_utf8_lossy(&bytes[..cap]);
        urls.extend(discover_embedded_routes(&body, &asset_url, base_url));
        if urls.len() >= 120 {
            break;
        }
    }

    dedupe_urls(urls)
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
    let Ok(mut url) = (if raw.starts_with("http://") || raw.starts_with("https://") {
        Url::parse(raw)
    } else {
        page_url.join(raw)
    }) else {
        return None;
    };
    url.set_fragment(None);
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

pub(super) fn normalize_url(mut url: Url) -> Url {
    url.set_fragment(None);
    url
}
