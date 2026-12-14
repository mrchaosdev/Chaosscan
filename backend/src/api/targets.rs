use axum::{
    extract::{Path, Query, State},
    http::{HeaderMap, StatusCode},
    Json,
};
use serde::{Deserialize, Serialize};
use uuid::Uuid;

use super::{
    handlers::{
        actor_from_headers, clean_text, default_job_engagement_name, enqueue_scan,
        ensure_target_in_scope, normalize_engine, normalize_scope_hosts, EnqueueContext,
    },
    responses::ScanJobResponse,
    state::AppState,
};
use crate::{
    db::{Database, EngagementDraft, TargetDraft, TargetSummary},
    error::ApiError,
    scanner::{normalize_allowed_target, ScanRequest},
};

const MAX_NAME_CHARS: usize = 120;
const MAX_NOTES_CHARS: usize = 2000;

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
pub(super) struct TargetList {
    enabled: bool,
    targets: Vec<TargetSummary>,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
pub(super) struct ListTargetsQuery {
    engagement_id: Option<String>,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
pub(super) struct TargetRequest {
    name: Option<String>,
    base_url: Option<String>,
    engagement_id: Option<String>,
    customer_name: Option<String>,
    engagement_name: Option<String>,
    scope_hosts: Option<Vec<String>>,
    engine: Option<String>,
    max_pages: Option<usize>,
    active_checks: Option<bool>,
    credential_profile_id: Option<String>,
    notes: Option<String>,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
pub(super) struct LaunchTargetScanRequest {
    authorized: Option<bool>,
    authorized_by: Option<String>,
}

pub(super) async fn list_targets(
    State(state): State<AppState>,
    Query(query): Query<ListTargetsQuery>,
) -> Result<Json<TargetList>, ApiError> {
    let Some(db) = &state.db else {
        return Ok(Json(TargetList {
            enabled: false,
            targets: Vec::new(),
        }));
    };
    let engagement_id = match query
        .engagement_id
        .as_deref()
        .map(str::trim)
        .filter(|value| !value.is_empty())
    {
        Some(raw) => Some(
            Uuid::parse_str(raw)
                .map_err(|_| ApiError::BadRequest("invalid engagementId".to_string()))?,
        ),
        None => None,
    };
    Ok(Json(TargetList {
        enabled: true,
        targets: db.list_targets(engagement_id).await?,
    }))
}

pub(super) async fn get_target(
    State(state): State<AppState>,
    Path(id): Path<Uuid>,
) -> Result<Json<TargetSummary>, ApiError> {
    let db = require_db(&state)?;
    Ok(Json(load_target(db, id).await?))
}

pub(super) async fn create_target(
    State(state): State<AppState>,
    headers: HeaderMap,
    Json(request): Json<TargetRequest>,
) -> Result<(StatusCode, Json<TargetSummary>), ApiError> {
    let db = require_db(&state)?;
    let actor = actor_from_headers(&headers);
    let draft = build_draft(&state, db, None, request, actor.as_deref()).await?;
    if db
        .find_target_by_url(draft.engagement_id, &draft.base_url, None)
        .await?
        .is_some()
    {
        return Err(duplicate_error());
    }
    let id = db.create_target(draft).await?;
    let target = load_target(db, id).await?;
    db.record_audit_event(None, actor.as_deref(), "target.created", audit_details(&target))
        .await?;
    Ok((StatusCode::CREATED, Json(target)))
}

pub(super) async fn update_target(
    State(state): State<AppState>,
    Path(id): Path<Uuid>,
    headers: HeaderMap,
    Json(request): Json<TargetRequest>,
) -> Result<Json<TargetSummary>, ApiError> {
    let db = require_db(&state)?;
    let current = load_target(db, id).await?;
    let actor = actor_from_headers(&headers);
    let draft = build_draft(&state, db, Some(&current), request, actor.as_deref()).await?;
    if db
        .find_target_by_url(draft.engagement_id, &draft.base_url, Some(id))
        .await?
        .is_some()
    {
        return Err(duplicate_error());
    }
    if !db.update_target(id, draft).await? {
        return Err(not_found());
    }
    let target = load_target(db, id).await?;
    db.record_audit_event(None, actor.as_deref(), "target.updated", audit_details(&target))
        .await?;
    Ok(Json(target))
}

pub(super) async fn delete_target(
    State(state): State<AppState>,
    Path(id): Path<Uuid>,
    headers: HeaderMap,
) -> Result<StatusCode, ApiError> {
    let db = require_db(&state)?;
    let target = load_target(db, id).await?;
    if !db.delete_target(id).await? {
        return Err(not_found());
    }
    db.record_audit_event(
        None,
        actor_from_headers(&headers).as_deref(),
        "target.deleted",
        audit_details(&target),
    )
    .await?;
    Ok(StatusCode::NO_CONTENT)
}

pub(super) async fn launch_target_scan(
    State(state): State<AppState>,
    Path(id): Path<Uuid>,
    headers: HeaderMap,
    Json(request): Json<LaunchTargetScanRequest>,
) -> Result<(StatusCode, Json<ScanJobResponse>), ApiError> {
    let db = require_db(&state)?;
    let target = load_target(db, id).await?;
    let actor = actor_from_headers(&headers);
    let scan_request = ScanRequest {
        target: target.base_url.clone(),
        profile: Some("custom".to_string()),
        max_pages: Some(target.max_pages.max(1) as usize),
        active_checks: Some(target.active_checks),
        engine: Some(target.engine.clone()),
        authorized: request.authorized,
        engagement_id: Some(target.engagement_id.clone()),
        customer_name: None,
        engagement_name: None,
        authorized_by: request.authorized_by,
        scope_hosts: target.scope_hosts.clone(),
        scope_notes: None,
        custom_headers: Default::default(),
        login: None,
        secondary_login: None,
        credential_profile_id: target.credential_profile_id.clone(),
    };
    let (scan_id, target_url, options) = enqueue_scan(
        &state,
        scan_request,
        actor.as_deref(),
        EnqueueContext {
            target_id: Some(id),
        },
    )
    .await?;
    Ok((
        StatusCode::ACCEPTED,
        Json(ScanJobResponse {
            scan_id: scan_id.to_string(),
            status: "queued".to_string(),
            target: target_url,
            options,
        }),
    ))
}

async fn build_draft(
    state: &AppState,
    db: &Database,
    current: Option<&TargetSummary>,
    request: TargetRequest,
    actor: Option<&str>,
) -> Result<TargetDraft, ApiError> {
    let raw_url = request
        .base_url
        .as_deref()
        .or(current.map(|target| target.base_url.as_str()))
        .map(str::trim)
        .filter(|value| !value.is_empty())
        .ok_or_else(|| ApiError::BadRequest("baseUrl is required".to_string()))?;
    let base_url = normalize_allowed_target(raw_url, &state.config)
        .await
        .map_err(|error| ApiError::BadRequest(error.to_string()))?;

    let requested_scope = request
        .scope_hosts
        .clone()
        .or_else(|| current.map(|target| target.scope_hosts.clone()))
        .unwrap_or_default();
    let scope_hosts = normalize_scope_hosts(&base_url, &requested_scope)?;
    ensure_target_in_scope(&base_url, &scope_hosts)?;

    let engagement_id = resolve_engagement(db, current, &request, &scope_hosts, actor).await?;

    let engine = normalize_engine(
        request
            .engine
            .as_deref()
            .or(current.map(|target| target.engine.as_str())),
    )?;
    let active_checks = request
        .active_checks
        .or(current.map(|target| target.active_checks))
        .unwrap_or(false)
        || matches!(engine.as_str(), "zap" | "nmap" | "nikto");
    let max_pages = state.config.clamp_pages(
        request
            .max_pages
            .or(current.map(|target| target.max_pages.max(1) as usize))
            .or(Some(50)),
    ) as i32;

    let credential_profile_id = match request.credential_profile_id.as_deref() {
        Some(raw) if raw.trim().is_empty() => None,
        Some(raw) => Some(
            Uuid::parse_str(raw.trim())
                .map_err(|_| ApiError::BadRequest("invalid credentialProfileId".to_string()))?,
        ),
        None => current
            .and_then(|target| target.credential_profile_id.as_deref())
            .and_then(|raw| Uuid::parse_str(raw).ok()),
    };
    if let Some(profile_id) = credential_profile_id {
        if engine != "rulescan" {
            return Err(ApiError::BadRequest(
                "credential profiles only work with the Chaos (rulescan) engine; ZAP/Nmap/Nikto \
                 scan unauthenticated"
                    .to_string(),
            ));
        }
        let profile = db
            .get_credential_profile(profile_id)
            .await?
            .ok_or_else(|| ApiError::BadRequest("credential profile not found".to_string()))?;
        if let Some(bound) = profile.engagement_id.as_deref() {
            if bound != engagement_id.to_string() {
                return Err(ApiError::BadRequest(
                    "that credential profile is bound to a different job".to_string(),
                ));
            }
        }
    }

    let name = match request.name.as_deref() {
        Some(raw) => clean_text(raw),
        None => current.map(|target| target.name.clone()).unwrap_or_default(),
    };
    let name = if name.is_empty() {
        url::Url::parse(&base_url)
            .ok()
            .and_then(|url| url.host_str().map(ToString::to_string))
            .unwrap_or_else(|| base_url.clone())
    } else {
        name
    };
    if name.chars().count() > MAX_NAME_CHARS {
        return Err(ApiError::BadRequest(format!(
            "target name must be at most {MAX_NAME_CHARS} characters"
        )));
    }

    let notes = match request.notes.as_deref() {
        Some(raw) => Some(clean_text(raw)).filter(|value| !value.is_empty()),
        None => current.and_then(|target| target.notes.clone()),
    };
    if notes
        .as_deref()
        .is_some_and(|value| value.chars().count() > MAX_NOTES_CHARS)
    {
        return Err(ApiError::BadRequest(format!(
            "notes must be at most {MAX_NOTES_CHARS} characters"
        )));
    }

    Ok(TargetDraft {
        engagement_id,
        name,
        base_url,
        scope_hosts,
        engine,
        max_pages,
        active_checks,
        credential_profile_id,
        notes,
        created_by: actor.map(ToString::to_string),
    })
}

async fn resolve_engagement(
    db: &Database,
    current: Option<&TargetSummary>,
    request: &TargetRequest,
    scope_hosts: &[String],
    actor: Option<&str>,
) -> Result<Uuid, ApiError> {
    if let Some(raw) = request
        .engagement_id
        .as_deref()
        .map(str::trim)
        .filter(|value| !value.is_empty())
    {
        let id = Uuid::parse_str(raw)
            .map_err(|_| ApiError::BadRequest("invalid engagementId".to_string()))?;
        if !db.engagement_exists(id).await? {
            return Err(ApiError::BadRequest("job not found".to_string()));
        }
        return Ok(id);
    }
    if let Some(customer_name) = request
        .customer_name
        .as_deref()
        .map(clean_text)
        .filter(|value| !value.is_empty())
    {
        let engagement_name = request
            .engagement_name
            .as_deref()
            .map(clean_text)
            .filter(|value| !value.is_empty())
            .unwrap_or_else(default_job_engagement_name);
        return Ok(db
            .get_or_create_engagement(EngagementDraft {
                customer_name,
                engagement_name,
                authorized_by: None,
                scope_hosts: scope_hosts.to_vec(),
                notes: None,
                created_by: actor.map(ToString::to_string),
            })
            .await?);
    }
    if let Some(current) = current {
        return Uuid::parse_str(&current.engagement_id)
            .map_err(|_| ApiError::Internal(anyhow::anyhow!("stored target has an invalid job id")));
    }
    Err(ApiError::BadRequest(
        "pick an existing job (engagementId) or name a customer (customerName)".to_string(),
    ))
}

fn require_db(state: &AppState) -> Result<&Database, ApiError> {
    state
        .db
        .as_ref()
        .ok_or_else(|| ApiError::BadRequest("targets require PostgreSQL persistence".to_string()))
}

async fn load_target(db: &Database, id: Uuid) -> Result<TargetSummary, ApiError> {
    db.get_target(id).await?.ok_or_else(not_found)
}

fn not_found() -> ApiError {
    ApiError::NotFound("target not found".to_string())
}

fn duplicate_error() -> ApiError {
    ApiError::BadRequest("this job already has a target with that URL".to_string())
}

fn audit_details(target: &TargetSummary) -> serde_json::Value {
    serde_json::json!({
        "targetId": target.id,
        "name": target.name,
        "baseUrl": target.base_url,
        "engagementId": target.engagement_id,
        "engine": target.engine,
        "maxPages": target.max_pages,
        "activeChecks": target.active_checks,
        "credentialProfileId": target.credential_profile_id,
    })
}
