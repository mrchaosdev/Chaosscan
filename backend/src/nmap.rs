//! Nmap engine: a real automated scan (not the frontend's upload-a-report
//! path in `frontend/lib/evidence-import.ts`). Spawns the `nmap` CLI as a
//! subprocess, parses its `-oX -` XML output, and maps open ports to
//! `ScanFinding`s — mirrors `zap.rs`'s shape (same generic on_progress
//! callback, same `ScanReport` result) but talks to a subprocess instead of
//! an HTTP sidecar daemon.
//!
//! Runs unprivileged (`-sT` TCP connect scan + `-Pn` skip host discovery),
//! deliberately trading scan stealth/speed for needing zero extra container
//! capabilities (no `NET_RAW`/`NET_ADMIN`) — verified against a real
//! throwaway target during development.

use std::{collections::HashSet, future::Future, process::Stdio, time::Duration};

use anyhow::{bail, Context, Result};
use chrono::Utc;
use tokio::{process::Command, time::timeout};
use url::Url;

use crate::{
    config::AppConfig,
    scanner::{normalize_allowed_target, ScanFinding, ScanOptions, ScanProgressEvent, ScanReport},
};

pub async fn nmap_scan_target<F, Fut>(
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
            "Nmap engine does not apply RuleScan authentication options; use rulescan for authenticated scans"
        );
    }
    let host = Url::parse(&target)
        .ok()
        .and_then(|url| url.host_str().map(ToString::to_string))
        .context("nmap target must include a host")?;

    let started_at = Utc::now();

    on_progress(ScanProgressEvent {
        phase: "nmap_starting".to_string(),
        percent: 5,
        pages_seen: 0,
        pages_total: options.max_pages,
        message: format!("Starting nmap scan of {host}"),
    })
    .await;

    let xml = run_nmap(&host, config).await?;

    on_progress(ScanProgressEvent {
        phase: "nmap_parsing".to_string(),
        percent: 90,
        pages_seen: 0,
        pages_total: options.max_pages,
        message: "Parsing nmap results".to_string(),
    })
    .await;

    let mut findings = parse_nmap_xml(&xml, &host)?;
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

async fn run_nmap(host: &str, config: &AppConfig) -> Result<String> {
    let child = Command::new(&config.nmap_binary)
        .args([
            "-oX",
            "-",
            "-Pn",
            "-sT",
            "--top-ports",
            &config.nmap_top_ports.to_string(),
            host,
        ])
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .kill_on_drop(true)
        .spawn()
        .with_context(|| format!("failed to start nmap command '{}'", config.nmap_binary))?;

    let output = timeout(
        Duration::from_secs(config.nmap_timeout_secs),
        child.wait_with_output(),
    )
    .await
    .context("nmap scan timed out")?
    .context("failed to wait for nmap process")?;

    if !output.status.success() {
        let stderr = String::from_utf8_lossy(&output.stderr);
        bail!(
            "nmap exited with {}: {}",
            output.status,
            sample(&stderr, 300)
        );
    }

    Ok(String::from_utf8_lossy(&output.stdout).into_owned())
}

fn parse_nmap_xml(xml: &str, fallback_host: &str) -> Result<Vec<ScanFinding>> {
    // nmap's `-oX` output always starts with `<!DOCTYPE nmaprun>`; roxmltree's
    // default ParsingOptions reject any DTD, so it must be explicitly allowed
    // (verified against real nmap 7.93 output during development).
    let parsing_options = roxmltree::ParsingOptions {
        allow_dtd: true,
        ..Default::default()
    };
    let doc = roxmltree::Document::parse_with_options(xml, parsing_options)
        .context("nmap returned invalid XML")?;
    let mut findings = Vec::new();

    for host_node in doc.descendants().filter(|node| node.has_tag_name("host")) {
        let is_up = host_node
            .children()
            .find(|node| node.has_tag_name("status"))
            .and_then(|node| node.attribute("state"))
            .map(|state| state == "up")
            .unwrap_or(true); // no <status> at all -- assume up rather than silently drop
        if !is_up {
            continue;
        }
        let address = host_node
            .children()
            .find(|node| node.has_tag_name("address"))
            .and_then(|node| node.attribute("addr"))
            .unwrap_or(fallback_host);

        let Some(ports_node) = host_node.children().find(|node| node.has_tag_name("ports"))
        else {
            continue;
        };
        for port_node in ports_node.children().filter(|node| node.has_tag_name("port")) {
            let is_open = port_node
                .children()
                .find(|node| node.has_tag_name("state"))
                .and_then(|node| node.attribute("state"))
                .map(|state| state == "open")
                .unwrap_or(false);
            if !is_open {
                continue;
            }
            let port_id = port_node.attribute("portid").unwrap_or("unknown");
            let protocol = port_node.attribute("protocol").unwrap_or("tcp");
            let service_node = port_node.children().find(|node| node.has_tag_name("service"));
            let service_name = service_node
                .and_then(|node| node.attribute("name"))
                .unwrap_or("unknown");
            let product = [
                service_node.and_then(|node| node.attribute("product")),
                service_node.and_then(|node| node.attribute("version")),
                service_node.and_then(|node| node.attribute("extrainfo")),
            ]
            .into_iter()
            .flatten()
            .collect::<Vec<_>>()
            .join(" ");

            let mut evidence = format!("State: open\nService: {service_name}");
            if !product.trim().is_empty() {
                evidence.push_str(&format!("\nProduct: {product}"));
            }

            findings.push(ScanFinding {
                oob_token: None,
                id: format!("nmap-open-{protocol}-{port_id}"),
                title: format!("Open service: {service_name} on {protocol}/{port_id}"),
                severity: severity_for_open_port(port_id, service_name).to_string(),
                confidence: "medium".to_string(),
                url: service_url(address, protocol, port_id, service_name),
                parameter: None,
                location: format!("{address}:{port_id}/{protocol}"),
                evidence,
                remediation: "Confirm the service is business-required, patched, access-controlled, and documented in the approved exposure inventory.".to_string(),
                references: vec!["https://nmap.org/book/man.html".to_string()],
                evidence_request: None,
                evidence_response: None,
            });
        }
    }

    Ok(findings)
}

/// Same bucketing as the frontend's manual-import `severityForOpenPort`
/// (`frontend/lib/evidence-import.ts`) -- kept in sync deliberately, not
/// shared code (different runtimes).
fn severity_for_open_port(port: &str, service: &str) -> &'static str {
    const RISKY_PORTS: &[&str] = &[
        "21", "23", "445", "1433", "1521", "3306", "3389", "5432", "5900", "6379", "9200",
        "27017",
    ];
    const ADMIN_PORTS: &[&str] = &["22", "25", "110", "139", "389", "636", "8080", "8443"];

    if RISKY_PORTS.contains(&port) {
        return "medium";
    }
    let service_lower = service.to_lowercase();
    let admin_service = ["ftp", "telnet", "smb", "rdp", "database", "redis", "mongo", "elastic"]
        .iter()
        .any(|keyword| service_lower.contains(keyword));
    if ADMIN_PORTS.contains(&port) || admin_service {
        return "low";
    }
    "info"
}

fn service_url(host: &str, protocol: &str, port: &str, service: &str) -> String {
    let lower = service.to_lowercase();
    if lower.contains("https") || port == "443" || port == "8443" {
        format!("https://{host}:{port}")
    } else if lower.contains("http") || port == "80" || port == "8080" {
        format!("http://{host}:{port}")
    } else {
        format!("{protocol}://{host}:{port}")
    }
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
