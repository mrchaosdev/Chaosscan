use std::collections::HashMap;

use anyhow::{bail, Context, Result};
use reqwest::{
    header::{HeaderMap, SET_COOKIE},
    Client,
};
use scraper::{Html, Selector};
use serde::{Deserialize, Serialize};
use url::Url;

use super::{response_text, scope::same_origin};

#[derive(Clone, Debug, Deserialize, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct LoginConfig {
    pub login_url: String,
    #[serde(default = "default_login_method")]
    pub method: String,
    #[serde(default = "default_username_field")]
    pub username_field: String,
    #[serde(default = "default_password_field")]
    pub password_field: String,
    pub username: String,
    pub password: String,
    #[serde(default)]
    pub extra_fields: HashMap<String, String>,
    #[serde(default)]
    pub success_url: Option<String>,
    #[serde(default)]
    pub success_text: Option<String>,
    #[serde(default)]
    pub failure_text: Option<String>,
}

fn default_login_method() -> String {
    "POST".to_string()
}

fn default_username_field() -> String {
    "username".to_string()
}

fn default_password_field() -> String {
    "password".to_string()
}

/// Returns the URL the session landed on after a successful login (the
/// verified `successUrl`'s post-redirect location if one was configured,
/// otherwise wherever the login request itself redirected to) — callers use
/// this to seed the crawl queue with the authenticated landing page, since
/// content only reachable from there (e.g. a dashboard) is otherwise
/// invisible unless the scan target happens to point at it directly.
pub(super) async fn authenticate_client(
    client: &Client,
    base_url: &Url,
    login: &LoginConfig,
    max_body_bytes: usize,
) -> Result<Url> {
    let login_url = resolve_same_origin_config_url(base_url, &login.login_url, "loginUrl")?;
    let username_field = login.username_field.trim();
    let password_field = login.password_field.trim();
    let username = login.username.trim();

    if username_field.is_empty() || password_field.is_empty() {
        bail!("login usernameField/passwordField cannot be empty");
    }
    if username.is_empty() || login.password.is_empty() {
        bail!("login username/password cannot be empty");
    }

    let mut form_fields = fetch_login_form_fields(client, &login_url, max_body_bytes)
        .await
        .unwrap_or_default();
    form_fields.extend(login.extra_fields.clone());
    form_fields.insert(username_field.to_string(), username.to_string());
    form_fields.insert(password_field.to_string(), login.password.clone());

    let method = login.method.trim().to_uppercase();
    let response = match method.as_str() {
        "GET" => {
            let mut url = login_url.clone();
            {
                let mut pairs = url.query_pairs_mut();
                for (name, value) in &form_fields {
                    pairs.append_pair(name, value);
                }
            }
            client
                .get(url)
                .send()
                .await
                .with_context(|| format!("failed to submit login request to {login_url}"))?
        }
        "POST" | "" => client
            .post(login_url.clone())
            .form(&form_fields)
            .send()
            .await
            .with_context(|| format!("failed to submit login request to {login_url}"))?,
        _ => bail!("login method must be GET or POST"),
    };

    let status = response.status().as_u16();
    let final_url = response.url().clone();
    let headers = response.headers().clone();
    let body = response_text(response, max_body_bytes).await;

    if status >= 400 {
        bail!(
            "login failed for {}: HTTP {status}",
            safe_username(username)
        );
    }

    if login_response_has_failure(login, &body) {
        bail!(
            "login failed for {}: failure marker was present in the response",
            safe_username(username)
        );
    }

    if let Some(success_url) = login
        .success_url
        .as_deref()
        .map(str::trim)
        .filter(|value| !value.is_empty())
    {
        return verify_authenticated_url(client, base_url, success_url, login, max_body_bytes).await;
    }

    if login_response_is_success(login, &login_url, &final_url, &headers, &body) {
        Ok(final_url)
    } else {
        bail!(
            "login did not establish a clear authenticated session for {}",
            safe_username(username)
        )
    }
}

async fn fetch_login_form_fields(
    client: &Client,
    login_url: &Url,
    max_body_bytes: usize,
) -> Result<HashMap<String, String>> {
    let response = client
        .get(login_url.clone())
        .send()
        .await
        .with_context(|| format!("failed to load login page {login_url}"))?;
    if !response.status().is_success() {
        return Ok(HashMap::new());
    }
    let body = response_text(response, max_body_bytes).await;
    Ok(extract_login_hidden_fields(&body))
}

async fn verify_authenticated_url(
    client: &Client,
    base_url: &Url,
    success_url: &str,
    login: &LoginConfig,
    max_body_bytes: usize,
) -> Result<Url> {
    let url = resolve_same_origin_config_url(base_url, success_url, "successUrl")?;
    let response = client
        .get(url.clone())
        .send()
        .await
        .with_context(|| format!("failed to verify authenticated URL {url}"))?;
    let status = response.status().as_u16();
    let final_url = response.url().clone();
    let body = response_text(response, max_body_bytes).await;

    if status >= 400
        || login_response_has_failure(login, &body)
        || looks_like_login_page(&final_url, &body)
    {
        bail!("authenticated verification failed at {url}: HTTP {status}");
    }

    if let Some(success_text) = login
        .success_text
        .as_deref()
        .map(str::trim)
        .filter(|value| !value.is_empty())
    {
        let body_lower = body.to_lowercase();
        if !body_lower.contains(&success_text.to_lowercase()) {
            bail!("authenticated verification did not contain the configured successText");
        }
    }

    Ok(final_url)
}

fn resolve_same_origin_config_url(base_url: &Url, value: &str, field_name: &str) -> Result<Url> {
    let value = value.trim();
    if value.is_empty() {
        bail!("{field_name} cannot be empty");
    }
    let url = match Url::parse(value) {
        Ok(url) => url,
        Err(_) => base_url
            .join(value)
            .with_context(|| format!("invalid {field_name}: {value}"))?,
    };
    if !same_origin(&url, base_url) {
        bail!("{field_name} must stay on the target origin");
    }
    Ok(url)
}

fn extract_login_hidden_fields(body: &str) -> HashMap<String, String> {
    let mut fields = HashMap::new();
    let document = Html::parse_document(body);
    let Ok(selector) = Selector::parse("input[name]") else {
        return fields;
    };

    for input in document.select(&selector) {
        let value = input.value();
        let Some(name) = value.attr("name").map(str::trim).filter(|v| !v.is_empty()) else {
            continue;
        };
        let input_type = value.attr("type").unwrap_or("").to_lowercase();
        let name_lower = name.to_lowercase();
        let likely_token = name_lower.contains("csrf")
            || name_lower.contains("token")
            || name_lower.contains("nonce")
            || name_lower.contains("authenticity");
        if input_type == "hidden" || likely_token {
            fields.insert(
                name.to_string(),
                value.attr("value").unwrap_or("").to_string(),
            );
        }
    }

    fields
}

fn login_response_has_failure(login: &LoginConfig, body: &str) -> bool {
    if let Some(marker) = login
        .failure_text
        .as_deref()
        .map(str::trim)
        .filter(|value| !value.is_empty())
    {
        return body.to_lowercase().contains(&marker.to_lowercase());
    }

    let lower = body.to_lowercase();
    lower.contains("invalid password")
        || lower.contains("invalid username")
        || lower.contains("incorrect password")
        || lower.contains("login failed")
        || lower.contains("authentication failed")
}

fn login_response_is_success(
    login: &LoginConfig,
    login_url: &Url,
    final_url: &Url,
    headers: &HeaderMap,
    body: &str,
) -> bool {
    if let Some(marker) = login
        .success_text
        .as_deref()
        .map(str::trim)
        .filter(|value| !value.is_empty())
    {
        return body.to_lowercase().contains(&marker.to_lowercase());
    }

    let set_cookie = headers.get_all(SET_COOKIE).iter().next().is_some();
    set_cookie || !same_login_route(login_url, final_url) || !looks_like_login_page(final_url, body)
}

fn same_login_route(login_url: &Url, final_url: &Url) -> bool {
    same_origin(login_url, final_url)
        && login_url.path().trim_end_matches('/') == final_url.path().trim_end_matches('/')
}

fn looks_like_login_page(url: &Url, body: &str) -> bool {
    let path = url.path().to_lowercase();
    let body = body.to_lowercase();
    let login_path = path.contains("login")
        || path.contains("signin")
        || path.contains("sign-in")
        || path.contains("auth");
    login_path && body.contains("password") && body.contains("<form")
}

pub(super) fn safe_username(username: &str) -> String {
    let trimmed = username.trim();
    if trimmed.len() <= 64 {
        return trimmed.to_string();
    }
    format!("{}...", trimmed.chars().take(64).collect::<String>())
}
