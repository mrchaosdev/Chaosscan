use std::time::Duration;

use axum::{
    extract::{Path, State},
    http::{header, HeaderMap, StatusCode},
    response::{IntoResponse, Response},
    Json,
};
use tokio::time::{sleep, Instant};
use url::Url;
use uuid::Uuid;

use super::{
    responses::{HealthResponse, ScanJobResponse},
    state::AppState,
};
use crate::{
    db::{
        EngagementDraft, FindingWorkflowUpdate, ScanHistoryResponse, ScanRunDraft,
        StoredScanFinding, StoredScanReport,
    },
    error::ApiError,
    rules::RuleSet,
    scanner::{normalize_allowed_target, scan_target, ScanOptions, ScanReport, ScanRequest},
};

pub(super) async fn health(State(state): State<AppState>) -> (StatusCode, Json<HealthResponse>) {
    let (database, queue_stats, status_code, status) = match &state.db {
        Some(db) => match db.queue_stats().await {
            Ok(stats) => ("ok", Some(stats), StatusCode::OK, "ok"),
            Err(_) => ("error", None, StatusCode::SERVICE_UNAVAILABLE, "degraded"),
        },
        None => ("disabled", None, StatusCode::OK, "ok"),
    };

    (
        status_code,
        Json(HealthResponse {
            status,
            service: "rulescan-backend",
            version: env!("CARGO_PKG_VERSION"),
            persistence: if state.db.is_some() {
                "enabled"
            } else {
                "disabled"
            },
            queue: if state.db.is_some() {
                "external-worker"
            } else {
                "disabled"
            },
            database,
            redis_configured: state.config.redis_url.is_some(),
            rule_count: state.rules.active_count(),
            queue_stats,
        }),
    )
}

pub(super) async fn get_rules(State(state): State<AppState>) -> Json<RuleSet> {
    Json((*state.rules).clone())
}

pub(super) async fn create_scan_job(
    State(state): State<AppState>,
    headers: HeaderMap,
    Json(request): Json<ScanRequest>,
) -> Result<(StatusCode, Json<ScanJobResponse>), ApiError> {
    let actor = actor_from_headers(&headers);
    let (scan_id, target, options) = enqueue_scan(&state, request, actor.as_deref()).await?;
    Ok((
        StatusCode::ACCEPTED,
        Json(ScanJobResponse {
            scan_id: scan_id.to_string(),
            status: "queued".to_string(),
            target,
            options,
        }),
    ))
}

pub(super) async fn run_scan_compat(
    State(state): State<AppState>,
    headers: HeaderMap,
    Json(request): Json<ScanRequest>,
) -> Result<Response, ApiError> {
    if state.db.is_none() {
        let engine = normalize_engine(request.engine.as_deref())?;
        if engine == "zap" {
            return Err(ApiError::BadRequest(
                "ZAP engine requires PostgreSQL worker mode".to_string(),
            ));
        }
        let active_checks = request.active_checks.unwrap_or(false);
        ensure_authorized(active_checks, request.authorized)?;
        let target = normalize_allowed_target(&request.target, &state.config)
            .await
            .map_err(|error| ApiError::BadRequest(error.to_string()))?;
        let options = ScanOptions {
            max_pages: state.config.clamp_pages(request.max_pages),
            active_checks,
            engine,
            custom_headers: request.custom_headers.clone(),
        };
        let mut report = scan_target(&target, options, &state.rules, &state.config).await?;
        report.scan_id = Some(Uuid::new_v4().to_string());
        return Ok(Json(report).into_response());
    }

    let actor = actor_from_headers(&headers);
    let (scan_id, _, _) = enqueue_scan(&state, request, actor.as_deref()).await?;
    let deadline = Instant::now() + Duration::from_secs(state.config.inline_scan_wait_secs);

    loop {
        let report = load_stored_scan(&state, scan_id).await?;
        match report.status.as_str() {
            "completed" => return Ok(Json(stored_to_report(report)).into_response()),
            "failed" => {
                return Err(ApiError::Internal(anyhow::anyhow!(report
                    .error_message
                    .unwrap_or_else(|| "scan failed".to_string()))));
            }
            _ if Instant::now() >= deadline => {
                return Ok((StatusCode::ACCEPTED, Json(report)).into_response());
            }
            _ => sleep(Duration::from_millis(250)).await,
        }
    }
}

pub(super) async fn list_scans(
    State(state): State<AppState>,
) -> Result<Json<ScanHistoryResponse>, ApiError> {
    let Some(db) = &state.db else {
        return Ok(Json(ScanHistoryResponse {
            enabled: false,
            scans: Vec::new(),
        }));
    };

    Ok(Json(ScanHistoryResponse {
        enabled: true,
        scans: db.list_scans(50).await?,
    }))
}

pub(super) async fn get_scan(
    State(state): State<AppState>,
    Path(scan_id): Path<Uuid>,
) -> Result<Json<StoredScanReport>, ApiError> {
    Ok(Json(load_stored_scan(&state, scan_id).await?))
}

pub(super) async fn list_engagements(
    State(state): State<AppState>,
) -> Result<Json<serde_json::Value>, ApiError> {
    let Some(db) = &state.db else {
        return Ok(Json(
            serde_json::json!({ "enabled": false, "engagements": [] }),
        ));
    };

    Ok(Json(serde_json::json!({
        "enabled": true,
        "engagements": db.list_engagements(50).await?
    })))
}

pub(super) async fn update_finding_workflow(
    State(state): State<AppState>,
    Path((scan_id, finding_id)): Path<(Uuid, Uuid)>,
    headers: HeaderMap,
    Json(update): Json<FindingWorkflowUpdate>,
) -> Result<Json<StoredScanFinding>, ApiError> {
    let Some(db) = &state.db else {
        return Err(ApiError::NotFound("scan history is disabled".to_string()));
    };
    let actor = actor_from_headers(&headers);
    let finding = db
        .update_finding_workflow(scan_id, finding_id, update)
        .await?
        .ok_or_else(|| ApiError::NotFound("finding not found".to_string()))?;
    db.record_audit_event(
        Some(scan_id),
        actor.as_deref(),
        "finding.workflow_updated",
        serde_json::json!({
            "findingInstanceId": finding.instance_id,
            "workflowStatus": finding.workflow_status,
        }),
    )
    .await?;

    Ok(Json(finding))
}

pub(super) async fn get_scan_markdown_report(
    State(state): State<AppState>,
    Path(scan_id): Path<Uuid>,
) -> Result<Response, ApiError> {
    let report = load_stored_scan(&state, scan_id).await?;
    let markdown = render_markdown_report(&report);
    Ok((
        [(header::CONTENT_TYPE, "text/markdown; charset=utf-8")],
        markdown,
    )
        .into_response())
}

async fn enqueue_scan(
    state: &AppState,
    request: ScanRequest,
    actor: Option<&str>,
) -> Result<(Uuid, String, ScanOptions), ApiError> {
    let engine = normalize_engine(request.engine.as_deref())?;
    let active_checks = request.active_checks.unwrap_or(false) || engine == "zap";
    let authorized = request.authorized.unwrap_or(false);
    ensure_authorized(active_checks, request.authorized)?;

    let Some(db) = &state.db else {
        return Err(ApiError::BadRequest(
            "scan jobs require DATABASE_URL/PostgreSQL persistence".to_string(),
        ));
    };

    let target = normalize_allowed_target(&request.target, &state.config)
        .await
        .map_err(|error| ApiError::BadRequest(error.to_string()))?;
    let scope_hosts = normalize_scope_hosts(&target, &request.scope_hosts)?;
    ensure_target_in_scope(&target, &scope_hosts)?;

    let engagement_id = if let Some(value) = request
        .engagement_id
        .as_deref()
        .filter(|v| !v.trim().is_empty())
    {
        Some(
            Uuid::parse_str(value.trim())
                .map_err(|_| ApiError::BadRequest("invalid engagementId".to_string()))?,
        )
    } else if request
        .customer_name
        .as_deref()
        .is_some_and(|v| !v.trim().is_empty())
        || request
            .engagement_name
            .as_deref()
            .is_some_and(|v| !v.trim().is_empty())
        || request
            .authorized_by
            .as_deref()
            .is_some_and(|v| !v.trim().is_empty())
        || !request.scope_hosts.is_empty()
        || request
            .scope_notes
            .as_deref()
            .is_some_and(|v| !v.trim().is_empty())
    {
        Some(
            db.create_engagement(EngagementDraft {
                customer_name: request
                    .customer_name
                    .as_deref()
                    .map(clean_text)
                    .filter(|v| !v.is_empty())
                    .unwrap_or_else(|| "Ad hoc customer".to_string()),
                engagement_name: request
                    .engagement_name
                    .as_deref()
                    .map(clean_text)
                    .filter(|v| !v.is_empty())
                    .unwrap_or_else(|| "Authorized web assessment".to_string()),
                authorized_by: request
                    .authorized_by
                    .as_deref()
                    .map(clean_text)
                    .filter(|v| !v.is_empty()),
                scope_hosts: scope_hosts.clone(),
                notes: request
                    .scope_notes
                    .as_deref()
                    .map(clean_text)
                    .filter(|v| !v.is_empty()),
                created_by: actor.map(ToString::to_string),
            })
            .await?,
        )
    } else {
        None
    };

    let options = ScanOptions {
        max_pages: state.config.clamp_pages(request.max_pages),
        active_checks,
        engine: engine.clone(),
        custom_headers: request.custom_headers.clone(),
    };
    let scan_id = db
        .create_scan_run(ScanRunDraft {
            target_url: &target,
            options: &options,
            authorized,
            created_by: actor,
            engagement_id,
            customer_name: request
                .customer_name
                .as_deref()
                .map(str::trim)
                .filter(|v| !v.is_empty()),
            engagement_name: request
                .engagement_name
                .as_deref()
                .map(str::trim)
                .filter(|v| !v.is_empty()),
            authorized_by: request
                .authorized_by
                .as_deref()
                .map(str::trim)
                .filter(|v| !v.is_empty()),
            scope_hosts: &scope_hosts,
            scan_engine: &engine,
        })
        .await?;
    db.record_audit_event(
        Some(scan_id),
        actor,
        "scan.created",
        serde_json::json!({
            "target": target.clone(),
            "engine": engine,
            "engagementId": engagement_id.map(|id| id.to_string()),
            "scopeHosts": scope_hosts,
            "activeChecks": active_checks,
            "maxPages": options.max_pages,
        }),
    )
    .await?;

    Ok((scan_id, target, options))
}

fn actor_from_headers(headers: &HeaderMap) -> Option<String> {
    headers
        .get("x-rulescan-actor")
        .and_then(|value| value.to_str().ok())
        .map(str::trim)
        .filter(|value| !value.is_empty())
        .map(ToString::to_string)
}

fn normalize_engine(value: Option<&str>) -> Result<String, ApiError> {
    let engine = value.unwrap_or("rulescan").trim().to_lowercase();
    match engine.as_str() {
        "" | "rulescan" => Ok("rulescan".to_string()),
        "zap" => Ok("zap".to_string()),
        _ => Err(ApiError::BadRequest(format!(
            "unsupported scan engine: {engine}"
        ))),
    }
}

fn normalize_scope_hosts(target: &str, requested: &[String]) -> Result<Vec<String>, ApiError> {
    let mut hosts = requested
        .iter()
        .map(|value| normalize_scope_host(value))
        .collect::<Result<Vec<_>, _>>()?;
    hosts.retain(|host| !host.is_empty());
    hosts.sort();
    hosts.dedup();

    if hosts.is_empty() {
        let target_host = Url::parse(target)
            .ok()
            .and_then(|url| url.host_str().map(ToString::to_string))
            .ok_or_else(|| ApiError::BadRequest("target URL must include a host".to_string()))?;
        hosts.push(target_host.to_lowercase());
    }

    Ok(hosts)
}

fn normalize_scope_host(value: &str) -> Result<String, ApiError> {
    let trimmed = value.trim().trim_end_matches('/').to_lowercase();
    if trimmed.is_empty() {
        return Ok(String::new());
    }
    if trimmed.starts_with("*.") {
        return Ok(trimmed);
    }
    if trimmed.contains("://") {
        return Url::parse(&trimmed)
            .ok()
            .and_then(|url| url.host_str().map(|host| host.to_lowercase()))
            .ok_or_else(|| ApiError::BadRequest(format!("invalid scope host: {value}")));
    }
    if trimmed.contains('/') {
        return Err(ApiError::BadRequest(format!("invalid scope host: {value}")));
    }
    Ok(trimmed)
}

fn ensure_target_in_scope(target: &str, scope_hosts: &[String]) -> Result<(), ApiError> {
    let host = Url::parse(target)
        .ok()
        .and_then(|url| url.host_str().map(|host| host.to_lowercase()))
        .ok_or_else(|| ApiError::BadRequest("target URL must include a host".to_string()))?;

    if scope_hosts.iter().any(|scope| scope_matches(&host, scope)) {
        return Ok(());
    }

    Err(ApiError::BadRequest(format!(
        "target host {host} is outside the authorized scope"
    )))
}

fn scope_matches(host: &str, scope: &str) -> bool {
    if let Some(suffix) = scope.strip_prefix("*.") {
        return host == suffix || host.ends_with(&format!(".{suffix}"));
    }
    host == scope
}

fn clean_text(value: &str) -> String {
    value.trim().chars().take(500).collect()
}

async fn load_stored_scan(state: &AppState, scan_id: Uuid) -> Result<StoredScanReport, ApiError> {
    let Some(db) = &state.db else {
        return Err(ApiError::NotFound("scan history is disabled".to_string()));
    };

    db.get_scan(scan_id)
        .await?
        .ok_or_else(|| ApiError::NotFound("scan not found".to_string()))
}

fn stored_to_report(report: StoredScanReport) -> ScanReport {
    ScanReport {
        scan_id: Some(report.id),
        target: report.target_url,
        started_at: report
            .started_at
            .clone()
            .or(report.queued_at.clone())
            .unwrap_or(report.created_at.clone()),
        finished_at: report.finished_at.unwrap_or(report.updated_at),
        options: report.options,
        pages: report.pages,
        findings: report
            .findings
            .into_iter()
            .map(stored_finding_to_core)
            .collect(),
    }
}

fn stored_finding_to_core(finding: StoredScanFinding) -> crate::scanner::ScanFinding {
    crate::scanner::ScanFinding {
        id: finding.id,
        title: finding.title,
        severity: finding.severity,
        confidence: finding.confidence,
        url: finding.url,
        parameter: finding.parameter,
        location: finding.location,
        evidence: finding.evidence,
        remediation: finding.remediation,
        references: finding.references,
    }
}

fn render_markdown_report(report: &StoredScanReport) -> String {
    let mut output = String::new();
    output.push_str("# RuleScan Security Assessment Report\n\n");
    output.push_str(&format!("**Target:** `{}`\n\n", report.target_url));
    if let Some(customer) = &report.customer_name {
        output.push_str(&format!("**Customer:** {}\n\n", customer));
    }
    if let Some(engagement) = &report.engagement_name {
        output.push_str(&format!("**Engagement:** {}\n\n", engagement));
    }
    if let Some(authorized_by) = &report.authorized_by {
        output.push_str(&format!("**Authorized by:** {}\n\n", authorized_by));
    }
    output.push_str(&format!("**Engine:** `{}`\n\n", report.scan_engine));
    output.push_str(&format!("**Status:** `{}`\n\n", report.status));
    output.push_str(&format!(
        "**Progress:** {}% ({})\n\n",
        report.progress_percent, report.progress_phase
    ));
    output.push_str(&format!("**Pages crawled:** {}\n\n", report.pages.len()));
    output.push_str(&format!("**Findings:** {}\n\n", report.findings.len()));

    output.push_str("## Severity Summary\n\n");
    for severity in ["critical", "high", "medium", "low", "info"] {
        let count = report
            .findings
            .iter()
            .filter(|finding| finding.severity.eq_ignore_ascii_case(severity))
            .count();
        output.push_str(&format!("- **{}:** {}\n", title_case(severity), count));
    }

    output.push_str("\n## Findings\n\n");
    if report.findings.is_empty() {
        output.push_str("No findings were recorded in this scan.\n");
        return output;
    }

    for (index, finding) in report.findings.iter().enumerate() {
        output.push_str(&format!(
            "### {}. {} [{}]\n\n",
            index + 1,
            finding.title,
            finding.severity.to_uppercase()
        ));
        output.push_str(&format!("- **Workflow:** `{}`\n", finding.workflow_status));
        output.push_str(&format!("- **Confidence:** {}\n", finding.confidence));
        output.push_str(&format!("- **URL:** `{}`\n", finding.url));
        output.push_str(&format!(
            "- **Location:** {}\n",
            finding.parameter.as_deref().unwrap_or(&finding.location)
        ));
        output.push_str(&format!("- **Evidence:** {}\n", finding.evidence));
        output.push_str(&format!("- **Remediation:** {}\n", finding.remediation));
        if let Some(notes) = &finding.remediation_notes {
            output.push_str(&format!("- **Remediation notes:** {}\n", notes));
        }
        if !finding.references.is_empty() {
            output.push_str("- **References:**\n");
            for reference in &finding.references {
                output.push_str(&format!("  - {}\n", reference));
            }
        }
        output.push('\n');
    }

    output
}

fn title_case(value: &str) -> String {
    let mut chars = value.chars();
    match chars.next() {
        Some(first) => first.to_uppercase().collect::<String>() + chars.as_str(),
        None => String::new(),
    }
}

fn ensure_authorized(active_checks: bool, authorized: Option<bool>) -> Result<(), ApiError> {
    if active_checks && authorized != Some(true) {
        return Err(ApiError::BadRequest(
            "activeChecks requires authorized=true for the target scope".to_string(),
        ));
    }
    Ok(())
}
