use axum::{
    extract::{Path, State},
    http::{HeaderMap, StatusCode},
    Json,
};
use serde::{Deserialize, Serialize};
use uuid::Uuid;

use super::{
    handlers::{actor_from_headers, clean_text},
    state::AppState,
};
use crate::{
    db::{CredentialProfileDraft, CredentialProfileSummary, CredentialSecrets, Database},
    error::ApiError,
    scanner::{check_authentication, normalize_allowed_target, AuthCheckReport},
};

const MAX_NAME_CHARS: usize = 120;
const MAX_DESCRIPTION_CHARS: usize = 1000;

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
pub(super) struct CredentialProfileList {
    enabled: bool,
    encryption_configured: bool,
    profiles: Vec<CredentialProfileSummary>,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
pub(super) struct CredentialProfileRequest {
    name: Option<String>,
    description: Option<String>,
    engagement_id: Option<String>,
    credentials: Option<CredentialSecrets>,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
pub(super) struct ValidateRequest {
    target: String,
}

pub(super) async fn list_credential_profiles(
    State(state): State<AppState>,
) -> Result<Json<CredentialProfileList>, ApiError> {
    let encryption_configured = state.config.credential_key.is_some();
    let Some(db) = &state.db else {
        return Ok(Json(CredentialProfileList {
            enabled: false,
            encryption_configured,
            profiles: Vec::new(),
        }));
    };
    Ok(Json(CredentialProfileList {
        enabled: true,
        encryption_configured,
        profiles: db.list_credential_profiles().await?,
    }))
}

pub(super) async fn get_credential_profile(
    State(state): State<AppState>,
    Path(id): Path<Uuid>,
) -> Result<Json<CredentialProfileSummary>, ApiError> {
    let db = require_db(&state)?;
    Ok(Json(load_profile(db, id).await?))
}

pub(super) async fn create_credential_profile(
    State(state): State<AppState>,
    headers: HeaderMap,
    Json(request): Json<CredentialProfileRequest>,
) -> Result<(StatusCode, Json<CredentialProfileSummary>), ApiError> {
    let db = require_db(&state)?;
    let key = state.config.credential_key.as_ref().ok_or_else(|| {
        ApiError::BadRequest(
            "saving credential profiles requires RULESCAN_CREDENTIAL_KEY, so the secrets are \
             encrypted at rest"
                .to_string(),
        )
    })?;
    let actor = actor_from_headers(&headers);

    let name = validated_name(request.name.as_deref())?;
    let description = validated_description(request.description.as_deref())?;
    let engagement_id = validated_engagement(db, request.engagement_id.as_deref()).await?;
    let secrets = request.credentials.ok_or_else(|| {
        ApiError::BadRequest("credentials are required to create a profile".to_string())
    })?;
    secrets.validate().map_err(ApiError::BadRequest)?;

    let id = db
        .create_credential_profile(
            CredentialProfileDraft {
                name,
                description,
                engagement_id,
                created_by: actor.clone(),
            },
            &secrets,
            key,
        )
        .await?;
    let profile = load_profile(db, id).await?;
    db.record_audit_event(
        None,
        actor.as_deref(),
        "credential_profile.created",
        audit_details(&profile),
    )
    .await?;
    Ok((StatusCode::CREATED, Json(profile)))
}

pub(super) async fn update_credential_profile(
    State(state): State<AppState>,
    Path(id): Path<Uuid>,
    headers: HeaderMap,
    Json(request): Json<CredentialProfileRequest>,
) -> Result<Json<CredentialProfileSummary>, ApiError> {
    let db = require_db(&state)?;
    let current = load_profile(db, id).await?;
    let actor = actor_from_headers(&headers);

    let name = match request.name.as_deref() {
        Some(name) => validated_name(Some(name))?,
        None => current.name.clone(),
    };
    let description = match request.description.as_deref() {
        Some(description) => validated_description(Some(description))?,
        None => current.description.clone(),
    };
    let engagement_id = match request.engagement_id.as_deref() {
        Some(raw) => validated_engagement(db, Some(raw)).await?,
        None => current
            .engagement_id
            .as_deref()
            .and_then(|raw| Uuid::parse_str(raw).ok()),
    };
    if let Some(secrets) = &request.credentials {
        if state.config.credential_key.is_none() {
            return Err(ApiError::BadRequest(
                "replacing profile credentials requires RULESCAN_CREDENTIAL_KEY".to_string(),
            ));
        }
        secrets.validate().map_err(ApiError::BadRequest)?;
    }

    let updated = db
        .update_credential_profile(
            id,
            CredentialProfileDraft {
                name,
                description,
                engagement_id,
                created_by: None,
            },
            request.credentials.as_ref(),
            state.config.credential_key.as_ref(),
        )
        .await?;
    if !updated {
        return Err(not_found());
    }
    let profile = load_profile(db, id).await?;
    let mut details = audit_details(&profile);
    details["credentialsReplaced"] = serde_json::json!(request.credentials.is_some());
    db.record_audit_event(None, actor.as_deref(), "credential_profile.updated", details)
        .await?;
    Ok(Json(profile))
}

pub(super) async fn delete_credential_profile(
    State(state): State<AppState>,
    Path(id): Path<Uuid>,
    headers: HeaderMap,
) -> Result<StatusCode, ApiError> {
    let db = require_db(&state)?;
    let profile = load_profile(db, id).await?;
    if !db.delete_credential_profile(id).await? {
        return Err(not_found());
    }
    db.record_audit_event(
        None,
        actor_from_headers(&headers).as_deref(),
        "credential_profile.deleted",
        audit_details(&profile),
    )
    .await?;
    Ok(StatusCode::NO_CONTENT)
}

pub(super) async fn validate_credential_profile(
    State(state): State<AppState>,
    Path(id): Path<Uuid>,
    headers: HeaderMap,
    Json(request): Json<ValidateRequest>,
) -> Result<Json<AuthCheckReport>, ApiError> {
    let db = require_db(&state)?;
    let target = normalize_allowed_target(&request.target, &state.config)
        .await
        .map_err(|error| ApiError::BadRequest(error.to_string()))?;
    let Some((secrets, _)) = db
        .load_credential_secrets(id, state.config.credential_key.as_ref())
        .await?
    else {
        return Err(not_found());
    };

    let report = match check_authentication(
        &target,
        &secrets.custom_headers,
        secrets.login.as_ref(),
        secrets.secondary_login.as_ref(),
        &state.config,
    )
    .await
    {
        Ok(report) => report,
        Err(error) => AuthCheckReport {
            ok: false,
            message: format!("{error:#}"),
            target: target.clone(),
            landing_url: None,
            checked_at: chrono::Utc::now().to_rfc3339(),
        },
    };

    db.record_credential_validation(id, report.ok, &report.message, &report.target)
        .await?;
    db.record_audit_event(
        None,
        actor_from_headers(&headers).as_deref(),
        "credential_profile.validated",
        serde_json::json!({
            "credentialProfileId": id.to_string(),
            "target": report.target,
            "ok": report.ok,
        }),
    )
    .await?;
    Ok(Json(report))
}

fn require_db(state: &AppState) -> Result<&Database, ApiError> {
    state.db.as_ref().ok_or_else(|| {
        ApiError::BadRequest("credential profiles require PostgreSQL persistence".to_string())
    })
}

async fn load_profile(db: &Database, id: Uuid) -> Result<CredentialProfileSummary, ApiError> {
    db.get_credential_profile(id).await?.ok_or_else(not_found)
}

fn not_found() -> ApiError {
    ApiError::NotFound("credential profile not found".to_string())
}

fn validated_name(raw: Option<&str>) -> Result<String, ApiError> {
    let name = clean_text(raw.unwrap_or_default());
    if name.is_empty() {
        return Err(ApiError::BadRequest("profile name is required".to_string()));
    }
    if name.chars().count() > MAX_NAME_CHARS {
        return Err(ApiError::BadRequest(format!(
            "profile name must be at most {MAX_NAME_CHARS} characters"
        )));
    }
    Ok(name)
}

fn validated_description(raw: Option<&str>) -> Result<Option<String>, ApiError> {
    let description = clean_text(raw.unwrap_or_default());
    if description.chars().count() > MAX_DESCRIPTION_CHARS {
        return Err(ApiError::BadRequest(format!(
            "description must be at most {MAX_DESCRIPTION_CHARS} characters"
        )));
    }
    Ok(Some(description).filter(|value| !value.is_empty()))
}

async fn validated_engagement(db: &Database, raw: Option<&str>) -> Result<Option<Uuid>, ApiError> {
    let Some(raw) = raw.map(str::trim).filter(|value| !value.is_empty()) else {
        return Ok(None);
    };
    let id = Uuid::parse_str(raw)
        .map_err(|_| ApiError::BadRequest("invalid engagementId".to_string()))?;
    if !db.engagement_exists(id).await? {
        return Err(ApiError::BadRequest("job not found".to_string()));
    }
    Ok(Some(id))
}

fn audit_details(profile: &CredentialProfileSummary) -> serde_json::Value {
    serde_json::json!({
        "credentialProfileId": profile.id,
        "name": profile.name,
        "engagementId": profile.engagement_id,
        "headerNames": profile.header_names,
        "loginUrl": profile.login_url,
        "loginUsername": profile.login_username,
        "secondaryLoginUsername": profile.secondary_login_username,
    })
}
