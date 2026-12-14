use std::time::Duration;

use axum::{
    extract::{Path, Query, State},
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
        EngagementDetail, EngagementDraft, ExternalEvidenceSourceDraft, FindingWorkflowUpdate,
        ScanHistoryResponse, ScanRunDraft, StoredScanFinding, StoredScanReport,
    },
    error::ApiError,
    rules::RuleSet,
    scanner::{normalize_allowed_target, scan_target, ScanOptions, ScanReport, ScanRequest},
};

#[derive(Debug, serde::Deserialize)]
#[serde(rename_all = "camelCase")]
pub(super) struct ExternalFindingsImportRequest {
    pub tool_id: Option<String>,
    pub tool_name: Option<String>,
    pub file_name: Option<String>,
    #[serde(default)]
    pub warnings: Vec<String>,
    #[serde(default)]
    pub findings: Vec<crate::scanner::ScanFinding>,
}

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

/// Prometheus text-exposition format (hand-rolled rather than pulling in a
/// metrics crate — two aggregate queries is not enough surface area to
/// justify a collection pipeline). Mounted under `api_routes`, so it
/// requires `X-Rulescan-Internal-Token` the same as every other internal
/// endpoint — a scrape target, not something to expose publicly.
pub(super) async fn metrics(State(state): State<AppState>) -> Result<Response, ApiError> {
    let mut body = String::new();
    let Some(db) = &state.db else {
        body.push_str("# persistence disabled, no metrics available\n");
        return Ok((
            StatusCode::OK,
            [(header::CONTENT_TYPE, "text/plain; version=0.0.4")],
            body,
        )
            .into_response());
    };

    let snapshot = db.metrics_snapshot().await?;

    body.push_str("# HELP rulescan_scans_total Scan runs by status\n");
    body.push_str("# TYPE rulescan_scans_total gauge\n");
    for (status, value) in [
        ("queued", snapshot.queue.queued),
        ("running", snapshot.queue.running),
        ("completed", snapshot.queue.completed),
        ("failed", snapshot.queue.failed),
        ("canceled", snapshot.queue.canceled),
    ] {
        body.push_str(&format!("rulescan_scans_total{{status=\"{status}\"}} {value}\n"));
    }

    body.push_str("# HELP rulescan_findings_total Stored findings by severity\n");
    body.push_str("# TYPE rulescan_findings_total gauge\n");
    for (severity, count) in &snapshot.findings_by_severity {
        body.push_str(&format!(
            "rulescan_findings_total{{severity=\"{severity}\"}} {count}\n"
        ));
    }

    Ok((
        StatusCode::OK,
        [(header::CONTENT_TYPE, "text/plain; version=0.0.4")],
        body,
    )
        .into_response())
}

pub(super) async fn create_scan_job(
    State(state): State<AppState>,
    headers: HeaderMap,
    Json(request): Json<ScanRequest>,
) -> Result<(StatusCode, Json<ScanJobResponse>), ApiError> {
    let actor = actor_from_headers(&headers);
    let (scan_id, target, options) = enqueue_scan(&state, request, actor.as_deref(), EnqueueContext::default()).await?;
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
        let _permit = state.inline_scan_semaphore.try_acquire().map_err(|_| {
            ApiError::Unavailable(
                "Too many concurrent scans on this no-database instance; try again shortly"
                    .to_string(),
            )
        })?;
        let defaults = scan_profile_defaults(request.profile.as_deref())?;
        let engine = normalize_engine(request.engine.as_deref().or(defaults.engine))?;
        if matches!(engine.as_str(), "zap" | "nmap" | "nikto") {
            return Err(ApiError::BadRequest(format!(
                "{engine} engine requires PostgreSQL worker mode (the backend image doesn't bundle {engine}; only the worker does)"
            )));
        }
        let active_checks = request.active_checks.unwrap_or(defaults.active_checks);
        ensure_authorized(active_checks, request.authorized)?;
        if request.credential_profile_id.is_some() {
            return Err(ApiError::BadRequest(
                "credential profiles require PostgreSQL persistence".to_string(),
            ));
        }
        let target = normalize_allowed_target(&request.target, &state.config)
            .await
            .map_err(|error| ApiError::BadRequest(error.to_string()))?;
        let options = ScanOptions {
            max_pages: state
                .config
                .clamp_pages(request.max_pages.or(defaults.max_pages)),
            active_checks,
            engine,
            custom_headers: request.custom_headers.clone(),
            login: request.login.clone(),
            secondary_login: request.secondary_login.clone(),
        };
        let mut report = scan_target(&target, options, &state.rules, &state.config).await?;
        report.scan_id = Some(Uuid::new_v4().to_string());
        return Ok(Json(report).into_response());
    }

    let actor = actor_from_headers(&headers);
    let (scan_id, _, _) = enqueue_scan(&state, request, actor.as_deref(), EnqueueContext::default()).await?;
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
            "canceled" => {
                return Ok((StatusCode::ACCEPTED, Json(report)).into_response());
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

pub(super) async fn cancel_scan(
    State(state): State<AppState>,
    Path(scan_id): Path<Uuid>,
    headers: HeaderMap,
) -> Result<Json<StoredScanReport>, ApiError> {
    let Some(db) = &state.db else {
        return Err(ApiError::NotFound("scan history is disabled".to_string()));
    };
    let actor = actor_from_headers(&headers);
    let canceled = db.cancel_scan(scan_id, "Cancellation requested").await?;
    if !canceled {
        let report = load_stored_scan(&state, scan_id).await?;
        if report.status != "queued" && report.status != "running" && report.status != "canceled" {
            return Err(ApiError::BadRequest(format!(
                "scan is already {}",
                report.status
            )));
        }
    }
    db.record_audit_event(
        Some(scan_id),
        actor.as_deref(),
        "scan.canceled",
        serde_json::json!({ "scanId": scan_id }),
    )
    .await?;

    Ok(Json(load_stored_scan(&state, scan_id).await?))
}

#[derive(Debug, serde::Deserialize)]
#[serde(rename_all = "camelCase")]
pub(super) struct ListEngagementsQuery {
    page: Option<i64>,
    page_size: Option<i64>,
}

pub(super) async fn list_engagements(
    State(state): State<AppState>,
    Query(query): Query<ListEngagementsQuery>,
) -> Result<Json<serde_json::Value>, ApiError> {
    let Some(db) = &state.db else {
        return Ok(Json(
            serde_json::json!({ "enabled": false, "engagements": [], "total": 0 }),
        ));
    };

    let page = query.page.unwrap_or(1).max(1);
    let page_size = query.page_size.unwrap_or(20).clamp(1, 100);
    let offset = (page - 1) * page_size;

    let (engagements, total) = db.list_engagements(page_size, offset).await?;

    Ok(Json(serde_json::json!({
        "enabled": true,
        "engagements": engagements,
        "total": total
    })))
}

pub(super) async fn get_engagement_detail(
    State(state): State<AppState>,
    Path(engagement_id): Path<Uuid>,
) -> Result<Json<EngagementDetail>, ApiError> {
    let Some(db) = &state.db else {
        return Err(ApiError::NotFound(
            "engagement history is disabled".to_string(),
        ));
    };
    let Some(engagement) = db.get_engagement(engagement_id).await? else {
        return Err(ApiError::NotFound("engagement not found".to_string()));
    };
    let scans = db.list_scans_for_engagement(engagement_id).await?;
    let findings = db.get_engagement_findings(engagement_id).await?;

    Ok(Json(EngagementDetail {
        engagement,
        scans,
        findings,
    }))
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

pub(super) async fn import_external_findings(
    State(state): State<AppState>,
    Path(scan_id): Path<Uuid>,
    headers: HeaderMap,
    Json(request): Json<ExternalFindingsImportRequest>,
) -> Result<Json<StoredScanReport>, ApiError> {
    let Some(db) = &state.db else {
        return Err(ApiError::NotFound("scan history is disabled".to_string()));
    };
    if request.findings.is_empty() {
        return Err(ApiError::BadRequest(
            "external findings import requires at least one finding".to_string(),
        ));
    }
    if request.findings.len() > 250 {
        return Err(ApiError::BadRequest(
            "external findings import is capped at 250 findings per request".to_string(),
        ));
    }
    load_stored_scan(&state, scan_id).await?;

    let actor = actor_from_headers(&headers);
    let outcome = db
        .append_scan_findings(
            scan_id,
            &request.findings,
            ExternalEvidenceSourceDraft {
                tool_id: request.tool_id.as_deref(),
                tool_name: request.tool_name.as_deref(),
                file_name: request.file_name.as_deref(),
                warnings: &request.warnings,
                created_by: actor.as_deref(),
            },
        )
        .await?;
    db.record_audit_event(
        Some(scan_id),
        actor.as_deref(),
        "scan.external_findings_imported",
        serde_json::json!({
            "toolId": request.tool_id,
            "toolName": request.tool_name,
            "fileName": request.file_name,
            "submittedFindings": request.findings.len(),
            "insertedFindings": outcome.inserted_findings,
            "warningCount": request.warnings.len(),
            "sourceId": outcome.source_id,
        }),
    )
    .await?;

    Ok(Json(load_stored_scan(&state, scan_id).await?))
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

#[derive(Clone, Copy, Debug, Default)]
pub(super) struct EnqueueContext {
    pub target_id: Option<Uuid>,
}

pub(super) async fn enqueue_scan(
    state: &AppState,
    mut request: ScanRequest,
    actor: Option<&str>,
    context: EnqueueContext,
) -> Result<(Uuid, String, ScanOptions), ApiError> {
    let defaults = scan_profile_defaults(request.profile.as_deref())?;
    let engine = normalize_engine(request.engine.as_deref().or(defaults.engine))?;
    let active_checks = request.active_checks.unwrap_or(defaults.active_checks)
        || matches!(engine.as_str(), "zap" | "nmap" | "nikto");
    let authorized = request.authorized.unwrap_or(false);
    ensure_authorized(active_checks, request.authorized)?;

    let Some(db) = &state.db else {
        return Err(ApiError::BadRequest(
            "scan jobs require DATABASE_URL/PostgreSQL persistence".to_string(),
        ));
    };

    let credential_profile = apply_credential_profile(state, db, &mut request).await?;
    ensure_engine_auth_support(&engine, &request)?;

    let target = normalize_allowed_target(&request.target, &state.config)
        .await
        .map_err(|error| ApiError::BadRequest(error.to_string()))?;
    let scope_hosts = normalize_scope_hosts(&target, &request.scope_hosts)?;
    ensure_target_in_scope(&target, &scope_hosts)?;

    let mut resolved_customer_name = request
        .customer_name
        .as_deref()
        .map(clean_text)
        .filter(|v| !v.is_empty());
    let mut resolved_engagement_name = request
        .engagement_name
        .as_deref()
        .map(clean_text)
        .filter(|v| !v.is_empty());
    let resolved_authorized_by = request
        .authorized_by
        .as_deref()
        .map(clean_text)
        .filter(|v| !v.is_empty());
    let resolved_scope_notes = request
        .scope_notes
        .as_deref()
        .map(clean_text)
        .filter(|v| !v.is_empty());

    let engagement_id = if let Some(value) = request
        .engagement_id
        .as_deref()
        .filter(|v| !v.trim().is_empty())
    {
        Some(
            Uuid::parse_str(value.trim())
                .map_err(|_| ApiError::BadRequest("invalid engagementId".to_string()))?,
        )
    } else {
        let customer_name = resolved_customer_name
            .clone()
            .unwrap_or_else(|| default_job_customer_name(&target, &scope_hosts));
        let engagement_name = resolved_engagement_name
            .clone()
            .unwrap_or_else(default_job_engagement_name);
        resolved_customer_name.get_or_insert_with(|| customer_name.clone());
        resolved_engagement_name.get_or_insert_with(|| engagement_name.clone());
        Some(
            db.get_or_create_engagement(EngagementDraft {
                customer_name,
                engagement_name,
                authorized_by: resolved_authorized_by.clone(),
                scope_hosts: scope_hosts.clone(),
                notes: resolved_scope_notes.clone(),
                created_by: actor.map(ToString::to_string),
            })
            .await?,
        )
    };

    if let Some((_, Some(bound_engagement))) = credential_profile {
        if engagement_id != Some(bound_engagement) {
            return Err(ApiError::BadRequest(
                "this credential profile is bound to a different job; pick that job or a \
                 profile that isn't bound to one"
                    .to_string(),
            ));
        }
    }
    let credential_profile_id = credential_profile.map(|(id, _)| id);

    let options = ScanOptions {
        max_pages: state
            .config
            .clamp_pages(request.max_pages.or(defaults.max_pages)),
        active_checks,
        engine: engine.clone(),
        custom_headers: request.custom_headers.clone(),
        login: request.login.clone(),
        secondary_login: request.secondary_login.clone(),
    };
    let scan_id = db
        .create_scan_run(
            ScanRunDraft {
                target_url: &target,
                options: &options,
                authorized,
                created_by: actor,
                engagement_id,
                customer_name: resolved_customer_name.as_deref(),
                engagement_name: resolved_engagement_name.as_deref(),
                authorized_by: resolved_authorized_by.as_deref(),
                scope_hosts: &scope_hosts,
                scan_engine: &engine,
                target_id: context.target_id,
                credential_profile_id,
            },
            state.config.credential_key.as_ref(),
        )
        .await?;
    db.record_audit_event(
        Some(scan_id),
        actor,
        "scan.created",
        serde_json::json!({
            "target": target.clone(),
            "engine": engine,
            "engagementId": engagement_id.map(|id| id.to_string()),
            "targetId": context.target_id.map(|id| id.to_string()),
            "credentialProfileId": credential_profile_id.map(|id| id.to_string()),
            "scopeHosts": scope_hosts,
            "activeChecks": active_checks,
            "maxPages": options.max_pages,
        }),
    )
    .await?;

    Ok((scan_id, target, options))
}

async fn apply_credential_profile(
    state: &AppState,
    db: &crate::db::Database,
    request: &mut ScanRequest,
) -> Result<Option<(Uuid, Option<Uuid>)>, ApiError> {
    let Some(raw) = request
        .credential_profile_id
        .as_deref()
        .map(str::trim)
        .filter(|value| !value.is_empty())
    else {
        return Ok(None);
    };
    let id = Uuid::parse_str(raw)
        .map_err(|_| ApiError::BadRequest("invalid credentialProfileId".to_string()))?;
    if !request.custom_headers.is_empty()
        || request.login.is_some()
        || request.secondary_login.is_some()
    {
        return Err(ApiError::BadRequest(
            "use either a saved credential profile or inline credentials, not both".to_string(),
        ));
    }
    let Some((secrets, bound_engagement)) = db
        .load_credential_secrets(id, state.config.credential_key.as_ref())
        .await?
    else {
        return Err(ApiError::NotFound("credential profile not found".to_string()));
    };
    request.custom_headers = secrets.custom_headers;
    request.login = secrets.login;
    request.secondary_login = secrets.secondary_login;
    Ok(Some((id, bound_engagement)))
}

pub(super) fn actor_from_headers(headers: &HeaderMap) -> Option<String> {
    headers
        .get("x-rulescan-actor")
        .and_then(|value| value.to_str().ok())
        .map(str::trim)
        .filter(|value| !value.is_empty())
        .map(ToString::to_string)
}

#[derive(Clone, Copy)]
struct ScanProfileDefaults {
    engine: Option<&'static str>,
    max_pages: Option<usize>,
    active_checks: bool,
}

fn scan_profile_defaults(value: Option<&str>) -> Result<ScanProfileDefaults, ApiError> {
    let profile = value.unwrap_or("standard").trim().to_lowercase();
    match profile.as_str() {
        "" | "standard" | "quick" => Ok(ScanProfileDefaults {
            engine: Some("rulescan"),
            max_pages: Some(50),
            active_checks: false,
        }),
        "passive" => Ok(ScanProfileDefaults {
            engine: Some("rulescan"),
            max_pages: Some(20),
            active_checks: false,
        }),
        "active" | "full" => Ok(ScanProfileDefaults {
            engine: Some("rulescan"),
            max_pages: Some(25),
            active_checks: true,
        }),
        "deep-chaos" | "deep_rulescan" | "deep-dast" => Ok(ScanProfileDefaults {
            engine: Some("rulescan"),
            max_pages: Some(150),
            active_checks: true,
        }),
        "zap" | "deep" => Ok(ScanProfileDefaults {
            engine: Some("zap"),
            max_pages: Some(150),
            active_checks: true,
        }),
        "custom" => Ok(ScanProfileDefaults {
            engine: None,
            max_pages: None,
            active_checks: false,
        }),
        _ => Err(ApiError::BadRequest(format!(
            "unsupported scan profile: {profile}"
        ))),
    }
}

pub(super) fn normalize_engine(value: Option<&str>) -> Result<String, ApiError> {
    let engine = value.unwrap_or("rulescan").trim().to_lowercase();
    match engine.as_str() {
        "" | "rulescan" => Ok("rulescan".to_string()),
        "zap" => Ok("zap".to_string()),
        "nmap" => Ok("nmap".to_string()),
        "nikto" => Ok("nikto".to_string()),
        _ => Err(ApiError::BadRequest(format!(
            "unsupported scan engine: {engine}"
        ))),
    }
}

/// zap/nmap/nikto are all orchestration engines that shell out to (or poll)
/// a separate tool instead of using RuleScan's own HTTP client, so none of
/// them can apply RuleScan's login/custom-header auth options.
fn ensure_engine_auth_support(engine: &str, request: &ScanRequest) -> Result<(), ApiError> {
    if matches!(engine, "zap" | "nmap" | "nikto")
        && (request.login.is_some()
            || request.secondary_login.is_some()
            || !request.custom_headers.is_empty())
    {
        return Err(ApiError::BadRequest(format!(
            "{engine} engine does not apply RuleScan authentication options; use rulescan for authenticated scans"
        )));
    }
    Ok(())
}

pub(super) fn normalize_scope_hosts(target: &str, requested: &[String]) -> Result<Vec<String>, ApiError> {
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

pub(super) fn ensure_target_in_scope(target: &str, scope_hosts: &[String]) -> Result<(), ApiError> {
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

pub(super) fn clean_text(value: &str) -> String {
    value.trim().chars().take(500).collect()
}

fn default_job_customer_name(target: &str, scope_hosts: &[String]) -> String {
    scope_hosts
        .first()
        .cloned()
        .or_else(|| {
            Url::parse(target)
                .ok()
                .and_then(|url| url.host_str().map(|host| host.to_lowercase()))
        })
        .unwrap_or_else(|| clean_text(target))
}

pub(super) fn default_job_engagement_name() -> String {
    "Web assessment".to_string()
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
        oob_token: None,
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
        evidence_request: finding.evidence_request,
        evidence_response: finding.evidence_response,
    }
}

/// One rule can legitimately fire on many URLs (e.g. a site-wide missing CSP
/// header matches on every crawled page). Without this, the report listed
/// one full block per (rule, URL) pair -- confirmed against a real report
/// (lumens.fun, 2026-07-10) where CSP/Server-Version/Cache-Control each
/// showed up 26-27 times for what is really one issue. Groups by rule id,
/// preserving first-seen order (callers pre-sort by severity).
struct FindingGroup<'a> {
    representative: &'a StoredScanFinding,
    urls: Vec<&'a str>,
}

fn group_findings_for_report(findings: &[StoredScanFinding]) -> Vec<FindingGroup<'_>> {
    let mut order: Vec<&str> = Vec::new();
    let mut by_id: std::collections::HashMap<&str, Vec<&StoredScanFinding>> =
        std::collections::HashMap::new();
    for finding in findings {
        by_id
            .entry(finding.id.as_str())
            .or_insert_with(|| {
                order.push(finding.id.as_str());
                Vec::new()
            })
            .push(finding);
    }
    order
        .into_iter()
        .map(|id| {
            let instances = &by_id[id];
            let mut urls: Vec<&str> = Vec::new();
            for finding in instances {
                let url = finding.url.as_str();
                if !urls.contains(&url) {
                    urls.push(url);
                }
            }
            FindingGroup {
                representative: instances[0],
                urls,
            }
        })
        .collect()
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
    if !report.scope_hosts.is_empty() {
        output.push_str(&format!(
            "**Scope hosts:** {}\n\n",
            report.scope_hosts.join(", ")
        ));
    }
    output.push_str(&format!(
        "**Authorization:** {}\n\n",
        if report.authorized {
            "Confirmed authorized scope"
        } else {
            "Not marked authorized"
        }
    ));
    output.push_str(&format!("**Engine:** `{}`\n\n", report.scan_engine));
    if report.options.active_checks || report.scan_engine == "zap" {
        output.push_str("**Assessment note:** Active findings are automated scanner results and should be validated before final risk acceptance.\n\n");
    }
    output.push_str(&format!("**Status:** `{}`\n\n", report.status));
    output.push_str(&format!(
        "**Progress:** {}% ({})\n\n",
        report.progress_percent, report.progress_phase
    ));
    output.push_str(&format!("**Pages crawled:** {}\n\n", report.pages.len()));
    let groups = group_findings_for_report(&report.findings);
    if groups.len() == report.findings.len() {
        output.push_str(&format!("**Findings:** {}\n\n", report.findings.len()));
    } else {
        output.push_str(&format!(
            "**Findings:** {} ({} unique)\n\n",
            report.findings.len(),
            groups.len()
        ));
    }

    if !report.external_evidence_sources.is_empty() {
        output.push_str("## Imported Evidence Sources\n\n");
        output.push_str("| Tool | File | Submitted | Inserted | Warnings | Imported At |\n");
        output.push_str("| --- | --- | ---: | ---: | ---: | --- |\n");
        for source in &report.external_evidence_sources {
            output.push_str(&format!(
                "| {} | {} | {} | {} | {} | {} |\n",
                source.tool_name,
                source.file_name.as_deref().unwrap_or("n/a"),
                source.submitted_finding_count,
                source.inserted_finding_count,
                source.warning_count,
                source.created_at
            ));
        }
        output.push('\n');
    }

    output.push_str("## Severity Summary\n\n");
    for severity in ["critical", "high", "medium", "low", "info"] {
        // Counts unique issues (one per rule id), not raw instances, so this
        // stays consistent with the grouped finding list below.
        let count = groups
            .iter()
            .filter(|group| group.representative.severity.eq_ignore_ascii_case(severity))
            .count();
        output.push_str(&format!("- **{}:** {}\n", title_case(severity), count));
    }

    output.push_str("\n## Findings\n\n");
    if groups.is_empty() {
        output.push_str("No findings were recorded in this scan.\n");
        return output;
    }

    const MAX_URLS_SHOWN: usize = 15;
    for (index, group) in groups.iter().enumerate() {
        let finding = group.representative;
        output.push_str(&format!(
            "### {}. {} [{}]\n\n",
            index + 1,
            finding.title,
            finding.severity.to_uppercase()
        ));
        output.push_str(&format!("- **Workflow:** `{}`\n", finding.workflow_status));
        output.push_str(&format!("- **Confidence:** {}\n", finding.confidence));
        if group.urls.len() == 1 {
            output.push_str(&format!("- **URL:** `{}`\n", group.urls[0]));
        } else {
            output.push_str(&format!("- **Affected URLs ({}):**\n", group.urls.len()));
            for url in group.urls.iter().take(MAX_URLS_SHOWN) {
                output.push_str(&format!("  - `{url}`\n"));
            }
            if group.urls.len() > MAX_URLS_SHOWN {
                output.push_str(&format!(
                    "  - ...and {} more\n",
                    group.urls.len() - MAX_URLS_SHOWN
                ));
            }
        }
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

    // Evidence for the representative instance only, per group -- numbered
    // to match the finding list above, not the raw (pre-grouping) instances.
    let evidence_entries: Vec<(usize, &StoredScanFinding)> = groups
        .iter()
        .map(|group| group.representative)
        .enumerate()
        .filter(|(_, finding)| {
            finding.evidence_request.is_some() || finding.evidence_response.is_some()
        })
        .collect();
    if !evidence_entries.is_empty() {
        output.push_str("## Evidence Appendix\n\n");
        for (index, finding) in evidence_entries {
            output.push_str(&format!("### {}. {}\n\n", index + 1, finding.title));
            if let Some(request) = &finding.evidence_request {
                output.push_str(&format!("**Request:**\n\n```\n{request}\n```\n\n"));
            }
            if let Some(response) = &finding.evidence_response {
                output.push_str(&format!("**Response:**\n\n```\n{response}\n```\n\n"));
            }
        }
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

pub(super) fn ensure_authorized(active_checks: bool, authorized: Option<bool>) -> Result<(), ApiError> {
    if active_checks && authorized != Some(true) {
        return Err(ApiError::BadRequest(
            "activeChecks requires authorized=true for the target scope".to_string(),
        ));
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn request(engine: &str, body: serde_json::Value) -> ScanRequest {
        let mut value = serde_json::json!({ "target": "https://example.com", "engine": engine });
        value
            .as_object_mut()
            .unwrap()
            .extend(body.as_object().unwrap().clone());
        serde_json::from_value(value).unwrap()
    }

    #[test]
    fn scan_profiles_resolve_to_their_documented_defaults() {
        let standard = scan_profile_defaults(None).unwrap();
        assert_eq!((standard.engine, standard.max_pages, standard.active_checks), (Some("rulescan"), Some(50), false));
        let active = scan_profile_defaults(Some(" FULL ")).unwrap();
        assert!(active.active_checks);
        let zap = scan_profile_defaults(Some("deep")).unwrap();
        assert_eq!(zap.engine, Some("zap"));
        let custom = scan_profile_defaults(Some("custom")).unwrap();
        assert_eq!((custom.engine, custom.max_pages), (None, None));
        assert!(scan_profile_defaults(Some("turbo")).is_err());
    }

    #[test]
    fn engines_are_normalized_and_unknown_ones_rejected() {
        assert_eq!(normalize_engine(None).unwrap(), "rulescan");
        assert_eq!(normalize_engine(Some(" NMAP ")).unwrap(), "nmap");
        assert!(normalize_engine(Some("sqlmap")).is_err());
    }

    #[test]
    fn active_checks_require_explicit_authorization() {
        assert!(ensure_authorized(false, None).is_ok());
        assert!(ensure_authorized(true, None).is_err());
        assert!(ensure_authorized(true, Some(false)).is_err());
        assert!(ensure_authorized(true, Some(true)).is_ok());
    }

    #[test]
    fn non_chaos_engines_refuse_every_kind_of_auth_material() {
        let headers = request("zap", serde_json::json!({ "customHeaders": { "Cookie": "s=1" } }));
        assert!(ensure_engine_auth_support("zap", &headers).is_err());

        let login = serde_json::json!({ "loginUrl": "/login", "username": "a", "password": "b" });
        let primary = request("nmap", serde_json::json!({ "login": login }));
        assert!(ensure_engine_auth_support("nmap", &primary).is_err());

        let secondary_only = request("nikto", serde_json::json!({ "secondaryLogin": login }));
        assert!(ensure_engine_auth_support("nikto", &secondary_only).is_err());

        assert!(ensure_engine_auth_support("rulescan", &primary).is_ok());
        assert!(ensure_engine_auth_support("zap", &request("zap", serde_json::json!({}))).is_ok());
    }

    #[test]
    fn scope_hosts_default_to_the_target_and_are_normalized() {
        assert_eq!(
            normalize_scope_hosts("https://App.Example.com/path", &[]).unwrap(),
            vec!["app.example.com"]
        );
        assert_eq!(
            normalize_scope_hosts(
                "https://example.com",
                &[
                    "https://API.example.com/".to_string(),
                    "*.Example.com".to_string(),
                    " ".to_string(),
                    "api.example.com".to_string(),
                ]
            )
            .unwrap(),
            vec!["*.example.com", "api.example.com"]
        );
        assert!(normalize_scope_hosts("https://example.com", &["example.com/admin".to_string()]).is_err());
    }

    #[test]
    fn targets_must_fall_inside_the_scope() {
        let scope = vec!["*.example.com".to_string(), "partner.io".to_string()];
        assert!(ensure_target_in_scope("https://example.com", &scope).is_ok());
        assert!(ensure_target_in_scope("https://a.b.example.com/x", &scope).is_ok());
        assert!(ensure_target_in_scope("https://partner.io", &scope).is_ok());
        assert!(ensure_target_in_scope("https://evil-example.com", &scope).is_err());
        assert!(ensure_target_in_scope("https://example.com.evil.io", &scope).is_err());
        assert!(ensure_target_in_scope("https://api.partner.io", &scope).is_err());
    }
}
