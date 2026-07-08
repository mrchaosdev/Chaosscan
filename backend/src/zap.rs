use std::{collections::HashSet, future::Future, time::Duration};

use anyhow::{bail, Context, Result};
use chrono::Utc;
use reqwest::Client;
use serde::Deserialize;
use tokio::time::sleep;
use url::Url;

use crate::{
    config::AppConfig,
    scanner::{
        normalize_allowed_target, ScanFinding, ScanOptions, ScanProgressEvent, ScanReport,
        ScannedPage,
    },
};

#[derive(Debug, Deserialize)]
struct ZapScanResponse {
    scan: String,
}

#[derive(Debug, Deserialize)]
struct ZapStatusResponse {
    status: String,
}

#[derive(Debug, Deserialize)]
struct ZapAlertsResponse {
    alerts: Vec<ZapAlert>,
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
struct ZapAlert {
    #[serde(default)]
    plugin_id: String,
    #[serde(default)]
    name: String,
    #[serde(default)]
    risk: String,
    #[serde(default)]
    confidence: String,
    #[serde(default)]
    url: String,
    #[serde(default)]
    param: String,
    #[serde(default)]
    evidence: String,
    #[serde(default)]
    description: String,
    #[serde(default)]
    solution: String,
    #[serde(default)]
    reference: String,
}

#[derive(Debug, Deserialize)]
struct ZapUrlsResponse {
    #[serde(default)]
    urls: Vec<String>,
}

struct ZapPollRequest<'a> {
    client: &'a Client,
    base: &'a str,
    config: &'a AppConfig,
    kind: &'a str,
    scan_id: &'a str,
    min_percent: i32,
    max_percent: i32,
    pages_total: usize,
}

pub async fn zap_scan_target<F, Fut>(
    target: &str,
    options: ScanOptions,
    config: &AppConfig,
    mut on_progress: F,
) -> Result<ScanReport>
where
    F: FnMut(ScanProgressEvent) -> Fut,
    Fut: Future<Output = ()>,
{
    let zap_api_url = config
        .zap_api_url
        .as_deref()
        .context("RULESCAN_ZAP_API_URL is required for ZAP engine scans")?;
    let target = normalize_allowed_target(target, config).await?;
    if options.login.is_some() || !options.custom_headers.is_empty() {
        bail!(
            "ZAP engine does not yet apply RuleScan authentication options; use rulescan for authenticated scans"
        );
    }
    let started_at = Utc::now();
    let client = Client::builder()
        .timeout(Duration::from_secs(30))
        .user_agent("RuleScan/0.1 zap-orchestrator")
        .build()
        .context("failed to build ZAP API client")?;

    on_progress(ScanProgressEvent {
        phase: "zap_starting".to_string(),
        percent: 2,
        pages_seen: 0,
        pages_total: options.max_pages,
        message: "Waiting for ZAP daemon".to_string(),
    })
    .await;
    wait_for_zap(&client, zap_api_url, config).await?;
    reset_zap_session(&client, zap_api_url, config).await?;

    on_progress(ScanProgressEvent {
        phase: "zap_spider".to_string(),
        percent: 5,
        pages_seen: 0,
        pages_total: options.max_pages,
        message: "Starting ZAP spider".to_string(),
    })
    .await;
    let spider_url = zap_url(
        zap_api_url,
        "/JSON/spider/action/scan/",
        config,
        &[
            ("url", target.as_str()),
            ("recurse", "true"),
            ("maxChildren", &options.max_pages.to_string()),
        ],
    )?;
    let spider: ZapScanResponse = client
        .get(spider_url)
        .send()
        .await?
        .error_for_status()?
        .json()
        .await?;
    poll_zap_status(
        ZapPollRequest {
            client: &client,
            base: zap_api_url,
            config,
            kind: "spider",
            scan_id: &spider.scan,
            min_percent: 5,
            max_percent: 45,
            pages_total: options.max_pages,
        },
        &mut on_progress,
    )
    .await?;

    if options.active_checks {
        on_progress(ScanProgressEvent {
            phase: "zap_active_scan".to_string(),
            percent: 45,
            pages_seen: 0,
            pages_total: options.max_pages,
            message: "Starting ZAP active scan".to_string(),
        })
        .await;
        let ascan_url = zap_url(
            zap_api_url,
            "/JSON/ascan/action/scan/",
            config,
            &[
                ("url", target.as_str()),
                ("recurse", "true"),
                ("inScopeOnly", "false"),
            ],
        )?;
        let ascan: ZapScanResponse = client
            .get(ascan_url)
            .send()
            .await?
            .error_for_status()?
            .json()
            .await?;
        poll_zap_status(
            ZapPollRequest {
                client: &client,
                base: zap_api_url,
                config,
                kind: "ascan",
                scan_id: &ascan.scan,
                min_percent: 45,
                max_percent: 90,
                pages_total: options.max_pages,
            },
            &mut on_progress,
        )
        .await?;
    }

    on_progress(ScanProgressEvent {
        phase: "zap_collecting_alerts".to_string(),
        percent: 94,
        pages_seen: 0,
        pages_total: options.max_pages,
        message: "Collecting ZAP alerts".to_string(),
    })
    .await;
    let alerts_url = zap_url(
        zap_api_url,
        "/JSON/core/view/alerts/",
        config,
        &[
            ("baseurl", target.as_str()),
            ("start", "0"),
            ("count", "9999"),
        ],
    )?;
    let alerts: ZapAlertsResponse = client
        .get(alerts_url)
        .send()
        .await?
        .error_for_status()?
        .json()
        .await?;

    let urls_url = zap_url(
        zap_api_url,
        "/JSON/core/view/urls/",
        config,
        &[("baseurl", target.as_str())],
    )?;
    let urls = client
        .get(urls_url)
        .send()
        .await?
        .error_for_status()?
        .json::<ZapUrlsResponse>()
        .await
        .unwrap_or(ZapUrlsResponse { urls: Vec::new() });

    let pages = urls
        .urls
        .into_iter()
        .take(options.max_pages)
        .map(|url| ScannedPage {
            url,
            status: 0,
            title: "ZAP discovered URL".to_string(),
            links: 0,
            forms: 0,
        })
        .collect::<Vec<_>>();
    let mut findings = alerts
        .alerts
        .into_iter()
        .map(zap_alert_to_finding)
        .collect::<Vec<_>>();
    finalize_zap_findings(&mut findings);

    Ok(ScanReport {
        scan_id: None,
        target,
        started_at: started_at.to_rfc3339(),
        finished_at: Utc::now().to_rfc3339(),
        options,
        pages,
        findings,
    })
}

async fn wait_for_zap(client: &Client, base: &str, config: &AppConfig) -> Result<()> {
    let url = zap_url(base, "/JSON/core/view/version/", config, &[])?;
    for _ in 0..30 {
        if client
            .get(url.clone())
            .send()
            .await
            .and_then(|response| response.error_for_status())
            .is_ok()
        {
            return Ok(());
        }
        sleep(Duration::from_secs(2)).await;
    }
    bail!("ZAP daemon is not reachable at {base}");
}

async fn reset_zap_session(client: &Client, base: &str, config: &AppConfig) -> Result<()> {
    let session_name = format!("rulescan-{}", Utc::now().timestamp_millis());
    let url = zap_url(
        base,
        "/JSON/core/action/newSession/",
        config,
        &[("name", &session_name), ("overwrite", "true")],
    )?;
    client
        .get(url)
        .send()
        .await?
        .error_for_status()
        .context("failed to reset ZAP session")?;
    Ok(())
}

async fn poll_zap_status<F, Fut>(request: ZapPollRequest<'_>, on_progress: &mut F) -> Result<()>
where
    F: FnMut(ScanProgressEvent) -> Fut,
    Fut: Future<Output = ()>,
{
    let path = if request.kind == "ascan" {
        "/JSON/ascan/view/status/"
    } else {
        "/JSON/spider/view/status/"
    };
    let status_url = zap_url(
        request.base,
        path,
        request.config,
        &[("scanId", request.scan_id)],
    )?;
    let max_ticks = request.config.zap_max_minutes.saturating_mul(30).max(1);

    for _ in 0..max_ticks {
        let status: ZapStatusResponse = request
            .client
            .get(status_url.clone())
            .send()
            .await?
            .error_for_status()?
            .json()
            .await?;
        let raw = status.status.parse::<i32>().unwrap_or(0).clamp(0, 100);
        let percent =
            request.min_percent + ((request.max_percent - request.min_percent) * raw / 100);
        on_progress(ScanProgressEvent {
            phase: format!("zap_{}", request.kind),
            percent,
            pages_seen: 0,
            pages_total: request.pages_total,
            message: format!("ZAP {} {raw}%", request.kind),
        })
        .await;

        if raw >= 100 {
            return Ok(());
        }
        sleep(Duration::from_secs(2)).await;
    }

    bail!("ZAP {} timed out", request.kind);
}

fn zap_url(base: &str, path: &str, config: &AppConfig, params: &[(&str, &str)]) -> Result<Url> {
    let mut url = Url::parse(base)
        .with_context(|| format!("invalid RULESCAN_ZAP_API_URL: {base}"))?
        .join(path)?;
    {
        let mut query = url.query_pairs_mut();
        if let Some(api_key) = &config.zap_api_key {
            query.append_pair("apikey", api_key);
        }
        for (name, value) in params {
            query.append_pair(name, value);
        }
    }
    Ok(url)
}

fn zap_alert_to_finding(alert: ZapAlert) -> ScanFinding {
    let evidence = if !alert.evidence.trim().is_empty() {
        alert.evidence
    } else if !alert.description.trim().is_empty() {
        alert.description
    } else {
        "ZAP reported this alert without a specific evidence string".to_string()
    };
    let remediation = if alert.solution.trim().is_empty() {
        "Review the ZAP alert and validate manually before sending a final customer report."
            .to_string()
    } else {
        alert.solution
    };

    ScanFinding {
        oob_token: None,
        id: if alert.plugin_id.is_empty() {
            "zap-alert".to_string()
        } else {
            format!("zap-{}", alert.plugin_id)
        },
        title: if alert.name.is_empty() {
            "ZAP Alert".to_string()
        } else {
            alert.name
        },
        severity: map_risk(&alert.risk),
        confidence: if alert.confidence.is_empty() {
            "medium".to_string()
        } else {
            alert.confidence.to_lowercase()
        },
        url: alert.url,
        parameter: if alert.param.trim().is_empty() {
            None
        } else {
            Some(alert.param)
        },
        location: "ZAP alert".to_string(),
        evidence,
        remediation,
        references: alert
            .reference
            .lines()
            .map(str::trim)
            .filter(|value| !value.is_empty())
            .map(ToString::to_string)
            .collect(),
        // ZAP's alert API doesn't include the raw request/response without an
        // extra per-alert `/JSON/core/view/message/` call; the `evidence` field
        // above already carries the matched snippet.
        evidence_request: None,
        evidence_response: None,
    }
}

fn map_risk(risk: &str) -> String {
    match risk.trim().to_lowercase().as_str() {
        "high" => "high",
        "medium" => "medium",
        "low" => "low",
        "informational" | "info" => "info",
        _ => "info",
    }
    .to_string()
}

fn finalize_zap_findings(findings: &mut Vec<ScanFinding>) {
    findings.sort_by(|a, b| {
        severity_rank(&b.severity)
            .cmp(&severity_rank(&a.severity))
            .then_with(|| confidence_rank(&b.confidence).cmp(&confidence_rank(&a.confidence)))
            .then_with(|| a.title.cmp(&b.title))
            .then_with(|| a.url.cmp(&b.url))
    });

    let mut seen = HashSet::new();
    findings.retain(|finding| {
        let location = finding
            .parameter
            .as_deref()
            .filter(|value| !value.trim().is_empty())
            .unwrap_or(&finding.location)
            .trim()
            .to_lowercase();
        seen.insert(format!(
            "{}|{}|{}",
            finding.id.to_lowercase(),
            finding.url.trim().to_lowercase(),
            location
        ))
    });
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
