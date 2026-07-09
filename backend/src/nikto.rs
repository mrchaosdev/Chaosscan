//! Nikto engine: a real automated scan (not the frontend's upload-a-report
//! path). Nikto ships as pure Perl source (no Debian package for bookworm),
//! so the worker image clones it and this module invokes it as
//! `perl nikto.pl ...` rather than a single binary on PATH.
//!
//! Nikto's `-output -` does not write JSON to stdout (verified empirically
//! against a real throwaway target during development — it just fails
//! silently), so this spawns Nikto with `-output <tempfile>` and reads the
//! file back after the process exits.
//!
//! Real Nikto v2.6.0 `-Format json` output (confirmed against a live scan,
//! not assumed) is a top-level **array** of per-host reports:
//! ```json
//! [{"host":"...","ip":"...","port":80,"server_banner":null,
//!   "start_time":"...","end_time":"...",
//!   "vulnerabilities":[{"id":"013587","method":"GET","msg":"...","references":"...","url":"/"}]}]
//! ```

use std::{future::Future, process::Stdio, time::Duration};

use anyhow::{bail, Context, Result};
use chrono::Utc;
use serde::Deserialize;
use tokio::{process::Command, time::timeout};
use url::Url;
use uuid::Uuid;

use crate::{
    config::AppConfig,
    scanner::{normalize_allowed_target, ScanFinding, ScanOptions, ScanProgressEvent, ScanReport},
};

#[derive(Debug, Deserialize)]
struct NiktoHostReport {
    #[serde(default)]
    host: String,
    #[serde(default)]
    port: i64,
    #[serde(default)]
    vulnerabilities: Vec<NiktoVulnerability>,
}

#[derive(Debug, Deserialize)]
struct NiktoVulnerability {
    #[serde(default)]
    id: String,
    #[serde(default)]
    method: String,
    #[serde(default)]
    msg: String,
    #[serde(default)]
    references: String,
    #[serde(default)]
    url: String,
}

pub async fn nikto_scan_target<F, Fut>(
    target: &str,
    options: ScanOptions,
    config: &AppConfig,
    mut on_progress: F,
) -> Result<ScanReport>
where
    F: FnMut(ScanProgressEvent) -> Fut,
    Fut: Future<Output = ()>,
{
    let target = normalize_allowed_target(target, config).await?;
    if options.login.is_some() || !options.custom_headers.is_empty() {
        bail!(
            "Nikto engine does not apply RuleScan authentication options; use rulescan for authenticated scans"
        );
    }
    let host_display = Url::parse(&target)
        .ok()
        .and_then(|url| url.host_str().map(ToString::to_string))
        .unwrap_or_else(|| target.clone());

    let started_at = Utc::now();

    on_progress(ScanProgressEvent {
        phase: "nikto_starting".to_string(),
        percent: 5,
        pages_seen: 0,
        pages_total: options.max_pages,
        message: format!("Starting nikto scan of {host_display}"),
    })
    .await;

    let reports = run_nikto(&target, config).await?;

    on_progress(ScanProgressEvent {
        phase: "nikto_parsing".to_string(),
        percent: 90,
        pages_seen: 0,
        pages_total: options.max_pages,
        message: "Parsing nikto results".to_string(),
    })
    .await;

    let mut findings = reports_to_findings(reports, &target);
    finalize_findings(&mut findings);

    Ok(ScanReport {
        scan_id: None,
        target,
        started_at: started_at.to_rfc3339(),
        finished_at: Utc::now().to_rfc3339(),
        options,
        pages: Vec::new(),
        findings,
    })
}

async fn run_nikto(target: &str, config: &AppConfig) -> Result<Vec<NiktoHostReport>> {
    let output_path = std::env::temp_dir().join(format!("nikto-{}.json", Uuid::new_v4()));

    let child = Command::new(&config.nikto_command)
        .args([
            config.nikto_script.as_str(),
            "-h",
            target,
            "-Format",
            "json",
            "-output",
            output_path.to_string_lossy().as_ref(),
            "-ask",
            "no",
        ])
        .stdout(Stdio::null())
        .stderr(Stdio::piped())
        .kill_on_drop(true)
        .spawn()
        .with_context(|| {
            format!(
                "failed to start nikto command '{} {}'",
                config.nikto_command, config.nikto_script
            )
        })?;

    let output = timeout(
        Duration::from_secs(config.nikto_timeout_secs),
        child.wait_with_output(),
    )
    .await
    .context("nikto scan timed out")?
    .context("failed to wait for nikto process")?;

    // Nikto prints a harmless "Failed to check for updates" line to stderr
    // even on a fully successful scan (verified against a live run) -- only
    // treat a non-zero exit as a real failure, don't gate on stderr content.
    if !output.status.success() {
        let stderr = String::from_utf8_lossy(&output.stderr);
        let _ = tokio::fs::remove_file(&output_path).await;
        bail!(
            "nikto exited with {}: {}",
            output.status,
            sample(&stderr, 300)
        );
    }

    let raw = tokio::fs::read_to_string(&output_path)
        .await
        .context("nikto did not produce an output file")?;
    let _ = tokio::fs::remove_file(&output_path).await;

    if raw.trim().is_empty() {
        return Ok(Vec::new());
    }
    serde_json::from_str(&raw).context("nikto returned invalid JSON")
}

fn reports_to_findings(reports: Vec<NiktoHostReport>, target: &str) -> Vec<ScanFinding> {
    let mut findings = Vec::new();
    for report in reports {
        let host = if report.host.trim().is_empty() {
            target.trim_end_matches('/').to_string()
        } else {
            report.host.clone()
        };
        for vuln in report.vulnerabilities {
            if vuln.msg.trim().is_empty() {
                continue;
            }
            let path = if vuln.url.trim().is_empty() {
                "/".to_string()
            } else {
                vuln.url.clone()
            };
            let full_url = build_url(&host, report.port, &path);
            let references = if vuln.references.trim().is_empty() {
                vec!["https://cirt.net/Nikto2".to_string()]
            } else {
                vec![vuln.references.clone()]
            };
            let test_id = if vuln.id.trim().is_empty() {
                "unknown".to_string()
            } else {
                vuln.id.clone()
            };

            findings.push(ScanFinding {
                oob_token: None,
                id: format!("nikto-{test_id}"),
                title: format!("Nikto: {}", summarize(&vuln.msg)),
                severity: severity_from_text(&vuln.msg).to_string(),
                confidence: "medium".to_string(),
                url: full_url,
                parameter: if vuln.method.trim().is_empty() {
                    None
                } else {
                    Some(vuln.method.clone())
                },
                location: path,
                evidence: vuln.msg,
                remediation: "Review the Nikto finding, remove default/exposed files, harden web server configuration, and patch affected software.".to_string(),
                references,
                evidence_request: None,
                evidence_response: None,
            });
        }
    }
    findings
}

fn build_url(host: &str, port: i64, path: &str) -> String {
    let scheme = if port == 443 || port == 8443 { "https" } else { "http" };
    let host_port = match port {
        0 | 80 | 443 => host.to_string(),
        _ => format!("{host}:{port}"),
    };
    let path = if path.starts_with('/') {
        path.to_string()
    } else {
        format!("/{path}")
    };
    format!("{scheme}://{host_port}{path}")
}

fn summarize(msg: &str) -> String {
    let trimmed = msg.trim();
    if trimmed.chars().count() > 80 {
        format!("{}...", trimmed.chars().take(80).collect::<String>())
    } else {
        trimmed.to_string()
    }
}

/// Same substring-matching heuristic as the frontend's `severityFromText`
/// (`frontend/lib/evidence-import.ts`) -- kept in sync deliberately.
fn severity_from_text(value: &str) -> &'static str {
    let lower = value.to_lowercase();
    if lower.contains("critical") {
        return "critical";
    }
    if lower.contains("high") || lower.contains("sql injection") || lower.contains("remote code") {
        return "high";
    }
    if lower.contains("medium") || lower.contains("xss") || lower.contains("default credential") {
        return "medium";
    }
    if lower.contains("low") {
        return "low";
    }
    "info"
}

fn sample(value: &str, max_chars: usize) -> String {
    let clean = value.replace(['\r', '\n', '\t'], " ");
    if clean.chars().count() > max_chars {
        format!("{}...", clean.chars().take(max_chars).collect::<String>())
    } else {
        clean
    }
}

fn finalize_findings(findings: &mut Vec<ScanFinding>) {
    findings.sort_by(|a, b| {
        severity_rank(&b.severity)
            .cmp(&severity_rank(&a.severity))
            .then_with(|| a.title.cmp(&b.title))
            .then_with(|| a.url.cmp(&b.url))
    });

    let mut seen = std::collections::HashSet::new();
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
