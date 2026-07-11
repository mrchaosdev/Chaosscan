use std::{collections::HashMap, process::Stdio, time::Duration};

use anyhow::{Context, Result};
use serde::{Deserialize, Serialize};
use tokio::{io::AsyncWriteExt, process::Command, time::timeout};
use url::Url;

use crate::config::AppConfig;

use super::{
    auth::LoginConfig,
    crawler::{normalize_url, should_crawl_url},
    scope::same_origin,
};

#[derive(Clone, Debug, Default)]
pub(super) struct BrowserDiscovery {
    pub(super) urls: Vec<Url>,
    pub(super) forms: Vec<BrowserForm>,
    pub(super) warnings: Vec<String>,
}

#[derive(Clone, Debug)]
pub(super) struct BrowserForm {
    pub(super) method: String,
    pub(super) action_url: Url,
    pub(super) input_names: Vec<String>,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct BrowserDiscoveryRequest<'a> {
    target: &'a str,
    max_pages: usize,
    max_urls: usize,
    timeout_ms: u64,
    custom_headers: &'a HashMap<String, String>,
    login: Option<&'a LoginConfig>,
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
struct BrowserDiscoveryOutput {
    #[serde(default)]
    urls: Vec<BrowserUrlOutput>,
    #[serde(default)]
    forms: Vec<BrowserFormOutput>,
    #[serde(default)]
    warnings: Vec<String>,
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
struct BrowserUrlOutput {
    url: String,
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
struct BrowserFormOutput {
    action_url: String,
    #[serde(default)]
    method: String,
    #[serde(default)]
    input_names: Vec<String>,
}

pub(super) fn should_run_browser_discovery(
    options_active: bool,
    max_pages: usize,
    config: &AppConfig,
) -> bool {
    config.browser_discovery_enabled
        && options_active
        && max_pages >= config.browser_discovery_min_pages
        && config.browser_discovery_max_pages > 0
}

/// A confirmed DOM-based XSS: the injected payload actually executed JS in a
/// real browser (observed via the exposed callback / native dialog), not just
/// reflected in the response.
#[derive(Clone, Debug)]
pub(super) struct DomXssFinding {
    pub(super) url: Url,
    pub(super) source: String,
    pub(super) sink: String,
    pub(super) payload: String,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct DomXssRequest<'a> {
    target: &'a str,
    candidate_urls: Vec<String>,
    max_urls: usize,
    timeout_ms: u64,
    custom_headers: &'a HashMap<String, String>,
    login: Option<&'a LoginConfig>,
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
struct DomXssOutput {
    #[serde(default)]
    findings: Vec<DomXssFindingOutput>,
    #[serde(default)]
    warnings: Vec<String>,
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
struct DomXssFindingOutput {
    url: String,
    #[serde(default)]
    source: String,
    #[serde(default)]
    sink: String,
    #[serde(default)]
    payload: String,
}

pub(super) fn should_run_dom_xss(options_active: bool, config: &AppConfig) -> bool {
    config.dom_xss_enabled && options_active && config.dom_xss_max_urls > 0
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct RuntimeSignalsRequest<'a> {
    target: &'a str,
    candidate_urls: Vec<String>,
    max_urls: usize,
    timeout_ms: u64,
    custom_headers: &'a HashMap<String, String>,
    login: Option<&'a LoginConfig>,
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
struct RuntimeSignalsOutput {
    #[serde(default)]
    signals: Vec<RuntimeSignalOutput>,
    #[serde(default)]
    warnings: Vec<String>,
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
struct RuntimeSignalOutput {
    url: String,
    #[serde(default)]
    kind: String,
    #[serde(default)]
    location: String,
    #[serde(default)]
    text: String,
}

pub(super) fn should_run_runtime_signals(options_active: bool, config: &AppConfig) -> bool {
    config.runtime_signals_enabled && options_active && config.runtime_signals_max_urls > 0
}

/// Renders `candidate_urls` in headless Chromium and captures console output,
/// actual `localStorage`/`sessionStorage` values, and same-origin XHR/fetch
/// response bodies -- content a plain HTTP crawl never sees. Infallible from
/// the caller's view, same degrade-gracefully contract as `probe_dom_xss`.
pub(super) async fn probe_runtime_signals(
    base_url: &Url,
    candidate_urls: &[Url],
    custom_headers: &HashMap<String, String>,
    login: Option<&LoginConfig>,
    config: &AppConfig,
) -> (Vec<super::passive::RuntimeSignal>, Vec<String>) {
    let request = RuntimeSignalsRequest {
        target: base_url.as_str(),
        candidate_urls: candidate_urls
            .iter()
            .take(config.runtime_signals_max_urls)
            .map(|url| url.to_string())
            .collect(),
        max_urls: config.runtime_signals_max_urls,
        timeout_ms: config.runtime_signals_timeout_secs.saturating_mul(1000),
        custom_headers,
        login,
    };

    let payload = match serde_json::to_vec(&request) {
        Ok(payload) => payload,
        Err(error) => {
            tracing::warn!(error = %error, "runtime signals probe skipped: serialize failed");
            return (Vec::new(), Vec::new());
        }
    };

    match run_browser_script(
        &config.browser_discovery_command,
        &config.runtime_signals_script,
        payload,
        config.runtime_signals_timeout_secs,
    )
    .await
    {
        Ok(stdout) => parse_runtime_signals_output(&stdout, base_url),
        Err(error) => {
            tracing::warn!(error = %error, "runtime signals probe skipped");
            (
                Vec::new(),
                vec![format!(
                    "Runtime signals probe skipped: {}",
                    sample_error(&error)
                )],
            )
        }
    }
}

fn parse_runtime_signals_output(
    stdout: &[u8],
    base_url: &Url,
) -> (Vec<super::passive::RuntimeSignal>, Vec<String>) {
    let output: RuntimeSignalsOutput = match serde_json::from_slice(stdout) {
        Ok(output) => output,
        Err(error) => {
            tracing::warn!(error = %error, "runtime signals probe returned invalid JSON");
            return (Vec::new(), Vec::new());
        }
    };

    let warnings = output
        .warnings
        .into_iter()
        .map(|warning| sample_text(&warning, 220))
        .collect();

    let mut signals = Vec::new();
    for item in output.signals {
        // Defense in depth: never surface a signal for a URL the script
        // somehow reported outside the target origin.
        let Ok(url) = Url::parse(&item.url) else {
            continue;
        };
        if !same_origin(&url, base_url) {
            continue;
        }
        signals.push(super::passive::RuntimeSignal {
            url: item.url,
            kind: sample_text(&item.kind, 20),
            location: sample_text(&item.location, 200),
            text: sample_text(&item.text, 4000),
        });
    }

    (signals, warnings)
}

/// Renders `candidate_urls` in headless Chromium, injecting execution payloads
/// into the URL fragment and each query parameter, and returns only confirmed
/// (actually-executed) DOM XSS. Infallible from the caller's view: any error
/// (Node/Playwright/Chromium missing, timeout) is logged and yields an empty
/// list, so DOM XSS detection degrades gracefully when the browser stack is
/// unavailable (exactly like `discover_browser_surface`).
pub(super) async fn probe_dom_xss(
    base_url: &Url,
    candidate_urls: &[Url],
    custom_headers: &HashMap<String, String>,
    login: Option<&LoginConfig>,
    config: &AppConfig,
) -> (Vec<DomXssFinding>, Vec<String>) {
    let request = DomXssRequest {
        target: base_url.as_str(),
        candidate_urls: candidate_urls
            .iter()
            .take(config.dom_xss_max_urls)
            .map(|url| url.to_string())
            .collect(),
        max_urls: config.dom_xss_max_urls,
        timeout_ms: config.dom_xss_timeout_secs.saturating_mul(1000),
        custom_headers,
        login,
    };

    let payload = match serde_json::to_vec(&request) {
        Ok(payload) => payload,
        Err(error) => {
            tracing::warn!(error = %error, "dom xss probe skipped: serialize failed");
            return (Vec::new(), Vec::new());
        }
    };

    match run_browser_script(
        &config.browser_discovery_command,
        &config.dom_xss_script,
        payload,
        config.dom_xss_timeout_secs,
    )
    .await
    {
        Ok(stdout) => parse_dom_xss_output(&stdout, base_url),
        Err(error) => {
            tracing::warn!(error = %error, "dom xss probe skipped");
            (
                Vec::new(),
                vec![format!("DOM XSS probe skipped: {}", sample_error(&error))],
            )
        }
    }
}

fn parse_dom_xss_output(stdout: &[u8], base_url: &Url) -> (Vec<DomXssFinding>, Vec<String>) {
    let output: DomXssOutput = match serde_json::from_slice(stdout) {
        Ok(output) => output,
        Err(error) => {
            tracing::warn!(error = %error, "dom xss probe returned invalid JSON");
            return (Vec::new(), Vec::new());
        }
    };

    let warnings = output
        .warnings
        .into_iter()
        .map(|warning| sample_text(&warning, 220))
        .collect();

    let mut findings = Vec::new();
    for item in output.findings {
        let Ok(url) = Url::parse(&item.url) else {
            continue;
        };
        // Defense in depth: never surface a finding for a URL the script
        // somehow reported outside the target origin.
        if !same_origin(&url, base_url) {
            continue;
        }
        findings.push(DomXssFinding {
            url,
            source: sample_text(&item.source, 120),
            sink: sample_text(&item.sink, 120),
            payload: sample_text(&item.payload, 300),
        });
    }

    (findings, warnings)
}

pub(super) async fn discover_browser_surface(
    base_url: &Url,
    custom_headers: &HashMap<String, String>,
    login: Option<&LoginConfig>,
    config: &AppConfig,
) -> BrowserDiscovery {
    let request = BrowserDiscoveryRequest {
        target: base_url.as_str(),
        max_pages: config.browser_discovery_max_pages,
        max_urls: config.browser_discovery_max_urls,
        timeout_ms: config.browser_discovery_timeout_secs.saturating_mul(1000),
        custom_headers,
        login,
    };

    match run_browser_discovery_script(&request, base_url, config).await {
        Ok(result) => result,
        Err(error) => {
            tracing::warn!(error = %error, "browser discovery skipped");
            BrowserDiscovery {
                urls: Vec::new(),
                forms: Vec::new(),
                warnings: vec![format!(
                    "Browser discovery skipped: {}",
                    sample_error(&error)
                )],
            }
        }
    }
}

async fn run_browser_discovery_script(
    request: &BrowserDiscoveryRequest<'_>,
    base_url: &Url,
    config: &AppConfig,
) -> Result<BrowserDiscovery> {
    let payload =
        serde_json::to_vec(request).context("failed to serialize browser discovery input")?;
    let stdout = run_browser_script(
        &config.browser_discovery_command,
        &config.browser_discovery_script,
        payload,
        config.browser_discovery_timeout_secs,
    )
    .await?;
    parse_browser_discovery_output(&stdout, base_url, config.browser_discovery_max_urls)
}

/// Spawns a Node browser-harness script, writes `payload` as JSON on its
/// stdin, and returns its stdout bytes. Shared by browser route-discovery
/// and DOM XSS probing — both use the same JSON-over-stdin/stdout, one-shot,
/// `timeout + 2s` grace, kill-on-drop contract.
async fn run_browser_script(
    command: &str,
    script: &str,
    payload: Vec<u8>,
    timeout_secs: u64,
) -> Result<Vec<u8>> {
    let mut child = Command::new(command)
        .arg(script)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .kill_on_drop(true)
        .spawn()
        .with_context(|| format!("failed to start browser command '{command}'"))?;

    let mut stdin = child
        .stdin
        .take()
        .context("browser command stdin was not available")?;
    let writer = tokio::spawn(async move {
        stdin.write_all(&payload).await?;
        stdin.shutdown().await
    });

    let timeout_duration = Duration::from_secs(timeout_secs.max(1) + 2);
    let output = timeout(timeout_duration, child.wait_with_output())
        .await
        .context("browser command timed out")?
        .context("failed to wait for browser command")?;
    let writer_result = writer.await.context("browser command stdin writer failed")?;

    if !output.status.success() {
        let stderr = String::from_utf8_lossy(&output.stderr);
        anyhow::bail!(
            "browser command exited with {}; {}",
            output.status,
            sample_text(&stderr, 220)
        );
    }
    writer_result.context("failed to write browser command input")?;

    Ok(output.stdout)
}

fn parse_browser_discovery_output(
    stdout: &[u8],
    base_url: &Url,
    max_urls: usize,
) -> Result<BrowserDiscovery> {
    let output: BrowserDiscoveryOutput =
        serde_json::from_slice(stdout).context("browser discovery returned invalid JSON")?;
    let mut result = BrowserDiscovery {
        urls: Vec::new(),
        forms: Vec::new(),
        warnings: output
            .warnings
            .into_iter()
            .map(|warning| sample_text(&warning, 220))
            .collect(),
    };

    for item in output.urls {
        if result.urls.len() >= max_urls {
            break;
        }
        let Ok(url) = Url::parse(&item.url) else {
            continue;
        };
        let url = normalize_url(url);
        if same_origin(&url, base_url)
            && should_crawl_url(&url)
            && !result.urls.iter().any(|existing| existing == &url)
        {
            result.urls.push(url);
        }
    }

    for form in output.forms {
        let Ok(action_url) = Url::parse(&form.action_url) else {
            continue;
        };
        let action_url = normalize_url(action_url);
        if !same_origin(&action_url, base_url) {
            continue;
        }
        let method = match form.method.trim().to_uppercase().as_str() {
            "GET" => "get",
            "POST" => "post",
            _ => "get",
        }
        .to_string();
        let mut input_names = form
            .input_names
            .into_iter()
            .map(|name| name.trim().to_lowercase())
            .filter(|name| !name.is_empty())
            .take(50)
            .collect::<Vec<_>>();
        input_names.sort();
        input_names.dedup();
        let candidate = BrowserForm {
            method,
            action_url,
            input_names,
        };
        if !result.forms.iter().any(|existing| {
            existing.method == candidate.method
                && existing.action_url == candidate.action_url
                && existing.input_names == candidate.input_names
        }) {
            result.forms.push(candidate);
        }
    }

    Ok(result)
}

fn sample_error(error: &anyhow::Error) -> String {
    sample_text(&error.to_string(), 180)
}

fn sample_text(value: &str, max_chars: usize) -> String {
    let mut output = value.replace(['\r', '\n', '\t'], " ");
    if output.chars().count() > max_chars {
        output = output.chars().take(max_chars).collect::<String>();
        output.push_str("...");
    }
    output
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_and_filters_browser_discovery_output() {
        let base = Url::parse("https://example.com/").unwrap();
        let raw = br#"{
          "urls": [
            {"url": "https://example.com/dashboard#top"},
            {"url": "https://example.com/static/app.js"},
            {"url": "https://other.example.com/admin"},
            {"url": "https://example.com/dashboard"}
          ],
          "forms": [
            {"actionUrl": "https://example.com/api/search", "method": "POST", "inputNames": ["q", "Q", ""]}
          ],
          "warnings": ["ok"]
        }"#;

        let result = parse_browser_discovery_output(raw, &base, 20).unwrap();

        assert_eq!(result.urls.len(), 1);
        assert_eq!(result.urls[0].as_str(), "https://example.com/dashboard");
        assert_eq!(result.forms.len(), 1);
        assert_eq!(result.forms[0].method, "post");
        assert_eq!(result.forms[0].input_names, vec!["q"]);
        assert_eq!(result.warnings, vec!["ok"]);
    }
}
