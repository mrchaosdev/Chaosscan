use std::collections::{HashMap, HashSet};

use anyhow::{Context, Result};
use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use serde_json::Value;
use sqlx::{postgres::PgPoolOptions, PgPool, Row};
use url::Url;
use uuid::Uuid;

use crate::scanner::{LoginConfig, ScanFinding, ScanOptions, ScanReport, ScannedPage};

mod credential_profiles;
mod targets;

pub use credential_profiles::{
    CredentialMetadata, CredentialProfileDraft, CredentialProfileSummary, CredentialSecrets,
};
pub use targets::{TargetDraft, TargetLastScan, TargetSummary};

/// (custom_headers, login, secondary_login) decoded from a claimed scan job row.
type DecodedJobCredentials = (HashMap<String, String>, Option<LoginConfig>, Option<LoginConfig>);

#[derive(Clone)]
pub struct Database {
    pool: PgPool,
}

#[derive(Clone, Debug)]
pub struct ScanJobRecord {
    pub id: Uuid,
    pub target_url: String,
    pub options: ScanOptions,
    pub authorized: bool,
    pub status: String,
    pub engagement_id: Option<Uuid>,
    pub attempt_count: i32,
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct LostJobSweep {
    pub requeued: u64,
    pub dead_lettered: u64,
}

#[derive(Clone, Copy, Debug)]
pub struct LostJobPolicy {
    pub heartbeat_stale_secs: i64,
    pub legacy_progress_stale_secs: i64,
    pub legacy_max_age_since_queued_secs: i64,
    pub max_attempts: i32,
}

#[derive(Clone, Debug, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct ScanHistoryResponse {
    pub enabled: bool,
    pub scans: Vec<ScanRunSummary>,
}

#[derive(Clone, Debug, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct ScanRunSummary {
    pub id: String,
    pub target_url: String,
    pub created_by: Option<String>,
    pub engagement_id: Option<String>,
    pub customer_name: Option<String>,
    pub engagement_name: Option<String>,
    pub authorized_by: Option<String>,
    pub status: String,
    pub scan_engine: String,
    pub active_checks: bool,
    pub max_pages: i32,
    pub progress_percent: i32,
    pub progress_phase: String,
    pub pages_seen: i32,
    pub estimated_total_pages: i32,
    pub progress_message: Option<String>,
    pub last_progress_at: Option<String>,
    pub finding_count: i32,
    pub critical_count: i32,
    pub high_count: i32,
    pub medium_count: i32,
    pub low_count: i32,
    pub error_message: Option<String>,
    pub started_at: Option<String>,
    pub finished_at: Option<String>,
    pub queued_at: Option<String>,
    pub created_at: String,
    pub updated_at: String,
}

#[derive(Clone, Debug, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct ScanQueueStats {
    pub queued: i64,
    pub running: i64,
    pub completed: i64,
    pub failed: i64,
    pub canceled: i64,
}

pub struct MetricsSnapshot {
    pub queue: ScanQueueStats,
    pub findings_by_severity: Vec<(String, i64)>,
}

#[derive(Clone, Debug, Deserialize, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct StoredScanReport {
    pub id: String,
    pub target_url: String,
    pub engagement_id: Option<String>,
    pub customer_name: Option<String>,
    pub engagement_name: Option<String>,
    pub authorized_by: Option<String>,
    pub scope_hosts: Vec<String>,
    pub authorized: bool,
    pub status: String,
    pub scan_engine: String,
    pub options: ScanOptions,
    pub pages: Vec<ScannedPage>,
    pub findings: Vec<StoredScanFinding>,
    pub external_evidence_sources: Vec<ExternalEvidenceSource>,
    pub progress_percent: i32,
    pub progress_phase: String,
    pub pages_seen: i32,
    pub estimated_total_pages: i32,
    pub progress_message: Option<String>,
    pub last_progress_at: Option<String>,
    pub error_message: Option<String>,
    pub progress_log: Vec<ScanProgressLog>,
    pub started_at: Option<String>,
    pub finished_at: Option<String>,
    pub queued_at: Option<String>,
    pub created_at: String,
    pub updated_at: String,
}

#[derive(Clone, Debug, Deserialize, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct ExternalEvidenceSource {
    pub id: String,
    pub tool_id: String,
    pub tool_name: String,
    pub file_name: Option<String>,
    pub submitted_finding_count: i32,
    pub inserted_finding_count: i32,
    pub warning_count: i32,
    pub warnings: Vec<String>,
    pub created_by: Option<String>,
    pub created_at: String,
}

#[derive(Clone, Debug)]
pub struct ExternalEvidenceSourceDraft<'a> {
    pub tool_id: Option<&'a str>,
    pub tool_name: Option<&'a str>,
    pub file_name: Option<&'a str>,
    pub warnings: &'a [String],
    pub created_by: Option<&'a str>,
}

#[derive(Clone, Debug)]
pub struct ExternalEvidenceImportOutcome {
    pub source_id: String,
    pub inserted_findings: usize,
}

#[derive(Clone, Debug, Deserialize, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct ScanProgressLog {
    pub id: String,
    pub phase: String,
    pub percent: i32,
    pub pages_seen: i32,
    pub estimated_total_pages: i32,
    pub message: String,
    pub created_at: String,
}

#[derive(Clone, Debug, Deserialize, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct StoredScanFinding {
    pub id: String,
    pub instance_id: String,
    pub title: String,
    pub severity: String,
    pub confidence: String,
    pub url: String,
    pub parameter: Option<String>,
    pub location: String,
    pub evidence: String,
    pub remediation: String,
    pub references: Vec<String>,
    pub workflow_status: String,
    pub assignee: Option<String>,
    pub remediation_notes: Option<String>,
    pub fixed_at: Option<String>,
    pub retest_status: Option<String>,
    pub evidence_request: Option<String>,
    pub evidence_response: Option<String>,
}

#[derive(Clone, Debug, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct EngagementSummary {
    pub id: String,
    pub customer_name: String,
    pub engagement_name: String,
    pub authorized_by: Option<String>,
    pub scope_hosts: Vec<String>,
    pub status: String,
    pub notes: Option<String>,
    pub created_at: String,
    pub updated_at: String,
    pub scan_count: i64,
    pub total_findings: i64,
}

/// A finding collapsed across every scan run in an engagement: identical
/// findings (same rule + URL + parameter/location) from repeat scans are
/// merged into one row with an occurrence count, rather than listed once per
/// scan. Field data (evidence, workflow status, etc.) reflects the most
/// recent occurrence.
#[derive(Clone, Debug, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct AggregatedFinding {
    pub id: String,
    /// The underlying scan_findings row id + its scan_id for the most recent
    /// occurrence, so the client can PATCH workflow status via the existing
    /// `/api/scans/{scanId}/findings/{findingId}` endpoint.
    pub instance_id: String,
    pub instance_scan_id: String,
    pub title: String,
    pub severity: String,
    pub confidence: String,
    pub url: String,
    pub parameter: Option<String>,
    pub location: String,
    pub evidence: String,
    pub remediation: String,
    pub references: Vec<String>,
    pub workflow_status: String,
    pub assignee: Option<String>,
    pub remediation_notes: Option<String>,
    pub fixed_at: Option<String>,
    pub retest_status: Option<String>,
    pub evidence_request: Option<String>,
    pub evidence_response: Option<String>,
    pub occurrence_count: i64,
    pub first_seen_at: String,
    pub last_seen_at: String,
    pub scan_ids: Vec<String>,
    /// How this finding compares to the most recent completed scan in the
    /// engagement: "new" (first appeared in that scan), "recurring" (present
    /// in that scan and at least one earlier one), or "fixed" (present in an
    /// earlier scan but absent from the most recent one). `None` when the
    /// engagement has fewer than two completed scans, since there's nothing
    /// to compare against yet.
    pub comparison_status: Option<String>,
}

#[derive(Clone, Debug, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct EngagementDetail {
    pub engagement: EngagementSummary,
    pub scans: Vec<ScanRunSummary>,
    pub findings: Vec<AggregatedFinding>,
}

#[derive(Clone, Debug)]
pub struct EngagementDraft {
    pub customer_name: String,
    pub engagement_name: String,
    pub authorized_by: Option<String>,
    pub scope_hosts: Vec<String>,
    pub notes: Option<String>,
    pub created_by: Option<String>,
}

#[derive(Clone, Debug)]
pub struct ScanRunDraft<'a> {
    pub target_url: &'a str,
    pub options: &'a ScanOptions,
    pub authorized: bool,
    pub created_by: Option<&'a str>,
    pub engagement_id: Option<Uuid>,
    pub customer_name: Option<&'a str>,
    pub engagement_name: Option<&'a str>,
    pub authorized_by: Option<&'a str>,
    pub scope_hosts: &'a [String],
    pub scan_engine: &'a str,
    pub target_id: Option<Uuid>,
    pub credential_profile_id: Option<Uuid>,
}

#[derive(Clone, Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct FindingWorkflowUpdate {
    pub workflow_status: Option<String>,
    pub assignee: Option<String>,
    pub remediation_notes: Option<String>,
    pub retest_status: Option<String>,
}

impl Database {
    pub async fn connect(database_url: &str) -> Result<Self> {
        let pool = PgPoolOptions::new()
            .max_connections(10)
            .connect(database_url)
            .await
            .context("failed to connect to PostgreSQL")?;
        Ok(Self { pool })
    }

    /// Runs `backend/migrations/*.sql` via sqlx's tracked migration runner
    /// (records applied migrations in `_sqlx_migrations`). Every statement in
    /// those files is `IF NOT EXISTS`/`ADD COLUMN IF NOT EXISTS`, so this is
    /// also a safe no-op against a database that was already brought to the
    /// same shape by an older, since-removed ad-hoc Rust migration function.
    pub async fn migrate(&self) -> Result<()> {
        sqlx::migrate!()
            .run(&self.pool)
            .await
            .context("failed to run database migrations")?;
        Ok(())
    }

    pub async fn create_scan_run(
        &self,
        draft: ScanRunDraft<'_>,
        credential_key: Option<&[u8; crate::crypto::KEY_LEN]>,
    ) -> Result<Uuid> {
        let id = Uuid::new_v4();

        // Login config and custom headers carry live credentials (cookies,
        // bearer tokens, login passwords). When a credential key is
        // configured they're stored only as AES-256-GCM ciphertext in the
        // *_enc columns, with the legacy plaintext columns left empty; the
        // legacy columns remain the storage path when no key is configured
        // (dev/local use).
        let headers_value = serde_json::to_value(&draft.options.custom_headers)
            .unwrap_or(serde_json::Value::Object(Default::default()));
        let login_value =
            serde_json::to_value(&draft.options.login).unwrap_or(serde_json::Value::Null);
        let secondary_login_value = serde_json::to_value(&draft.options.secondary_login)
            .unwrap_or(serde_json::Value::Null);

        let (headers_json, headers_enc) = match credential_key {
            Some(key) => (
                serde_json::Value::Object(Default::default()),
                Some(
                    crate::crypto::encrypt_json(key, &headers_value)
                        .context("failed to encrypt custom_headers")?,
                ),
            ),
            None => (sanitize_json_value(headers_value), None),
        };
        let (login_json, login_enc) = match credential_key {
            Some(key) if !login_value.is_null() => (
                serde_json::Value::Null,
                Some(
                    crate::crypto::encrypt_json(key, &login_value)
                        .context("failed to encrypt login_config")?,
                ),
            ),
            _ => (sanitize_json_value(login_value), None),
        };
        let (secondary_login_json, secondary_login_enc) = match credential_key {
            Some(key) if !secondary_login_value.is_null() => (
                serde_json::Value::Null,
                Some(
                    crate::crypto::encrypt_json(key, &secondary_login_value)
                        .context("failed to encrypt secondary_login_config")?,
                ),
            ),
            _ => (sanitize_json_value(secondary_login_value), None),
        };

        let scope_hosts_json = serde_json::to_value(sanitize_string_slice(draft.scope_hosts))?;
        sqlx::query(
            r#"
            INSERT INTO scan_runs (
                id, target_url, created_by, engagement_id, customer_name, engagement_name,
                authorized_by, scope_hosts, status, scan_engine, active_checks, max_pages,
                authorized, custom_headers, login_config, custom_headers_enc, login_config_enc,
                secondary_login_config, secondary_login_config_enc,
                target_id, credential_profile_id,
                progress_percent, progress_phase, pages_seen,
                estimated_total_pages, progress_message, last_progress_at, finding_count,
                critical_count, high_count, medium_count, low_count, pages, queued_at,
                created_at, updated_at
            )
            VALUES (
                $1, $2, $3, $4, $5, $6, $7, $8, 'queued', $9, $10, $11, $12, $13, $14, $15, $16,
                $17, $18, $19, $20,
                0, 'queued', 0, $11, 'Queued for worker', now(), 0, 0, 0, 0, 0,
                '[]'::jsonb, now(), now(), now()
            );
            "#,
        )
        .bind(id)
        .bind(sanitize_text(draft.target_url))
        .bind(sanitize_optional_str(draft.created_by))
        .bind(draft.engagement_id)
        .bind(sanitize_optional_str(draft.customer_name))
        .bind(sanitize_optional_str(draft.engagement_name))
        .bind(sanitize_optional_str(draft.authorized_by))
        .bind(scope_hosts_json)
        .bind(sanitize_text(draft.scan_engine))
        .bind(draft.options.active_checks)
        .bind(draft.options.max_pages as i32)
        .bind(draft.authorized)
        .bind(headers_json)
        .bind(login_json)
        .bind(headers_enc)
        .bind(login_enc)
        .bind(secondary_login_json)
        .bind(secondary_login_enc)
        .bind(draft.target_id)
        .bind(draft.credential_profile_id)
        .execute(&self.pool)
        .await?;
        Ok(id)
    }

    pub async fn create_engagement(&self, draft: EngagementDraft) -> Result<Uuid> {
        let id = Uuid::new_v4();
        let scope_hosts_json = serde_json::to_value(sanitize_string_slice(&draft.scope_hosts))?;
        sqlx::query(
            r#"
            INSERT INTO engagements (
                id, customer_name, engagement_name, authorized_by, scope_hosts,
                status, notes, created_by, created_at, updated_at
            )
            VALUES ($1, $2, $3, $4, $5, 'active', $6, $7, now(), now());
            "#,
        )
        .bind(id)
        .bind(sanitize_text(&draft.customer_name))
        .bind(sanitize_text(&draft.engagement_name))
        .bind(sanitize_optional_string(draft.authorized_by.as_ref()))
        .bind(scope_hosts_json)
        .bind(sanitize_optional_string(draft.notes.as_ref()))
        .bind(sanitize_optional_string(draft.created_by.as_ref()))
        .execute(&self.pool)
        .await?;
        Ok(id)
    }

    pub async fn get_or_create_engagement(&self, draft: EngagementDraft) -> Result<Uuid> {
        let customer_name = sanitize_text(draft.customer_name.trim());
        let engagement_name = sanitize_text(draft.engagement_name.trim());
        let scope_hosts = normalize_job_scope_hosts("", draft.scope_hosts);
        let scope_hosts_json = serde_json::to_value(&scope_hosts)?;

        if let Some(row) = sqlx::query(
            r#"
            SELECT id
            FROM engagements
            WHERE customer_name = $1
              AND engagement_name = $2
              AND scope_hosts = $3::jsonb
            ORDER BY created_at DESC
            LIMIT 1;
            "#,
        )
        .bind(&customer_name)
        .bind(&engagement_name)
        .bind(scope_hosts_json.clone())
        .fetch_optional(&self.pool)
        .await?
        {
            let engagement_id: Uuid = row.try_get("id")?;
            sqlx::query(
                r#"
                UPDATE engagements
                SET authorized_by = COALESCE(authorized_by, $2),
                    notes = COALESCE(notes, $3),
                    updated_at = now()
                WHERE id = $1;
                "#,
            )
            .bind(engagement_id)
            .bind(sanitize_optional_string(draft.authorized_by.as_ref()))
            .bind(sanitize_optional_string(draft.notes.as_ref()))
            .execute(&self.pool)
            .await?;
            return Ok(engagement_id);
        }

        self.create_engagement(EngagementDraft {
            customer_name,
            engagement_name,
            authorized_by: draft.authorized_by,
            scope_hosts,
            notes: draft.notes,
            created_by: draft.created_by,
        })
        .await
    }

    pub async fn record_audit_event(
        &self,
        scan_id: Option<Uuid>,
        actor: Option<&str>,
        action: &str,
        details: Value,
    ) -> Result<()> {
        sqlx::query(
            r#"
            INSERT INTO audit_events (id, scan_id, actor, action, details, created_at)
            VALUES ($1, $2, $3, $4, $5, now());
            "#,
        )
        .bind(Uuid::new_v4())
        .bind(scan_id)
        .bind(sanitize_optional_str(actor))
        .bind(sanitize_text(action))
        .bind(sanitize_json_value(details))
        .execute(&self.pool)
        .await?;
        Ok(())
    }

    pub async fn queue_stats(&self) -> Result<ScanQueueStats> {
        let row = sqlx::query(
            r#"
            SELECT
                COUNT(*) FILTER (WHERE status = 'queued') AS queued,
                COUNT(*) FILTER (WHERE status = 'running') AS running,
                COUNT(*) FILTER (WHERE status = 'completed') AS completed,
                COUNT(*) FILTER (WHERE status = 'failed') AS failed,
                COUNT(*) FILTER (WHERE status = 'canceled') AS canceled
            FROM scan_runs;
            "#,
        )
        .fetch_one(&self.pool)
        .await?;

        Ok(ScanQueueStats {
            queued: row.try_get("queued")?,
            running: row.try_get("running")?,
            completed: row.try_get("completed")?,
            failed: row.try_get("failed")?,
            canceled: row.try_get("canceled")?,
        })
    }

    /// Snapshot used by the `/metrics` endpoint. Deliberately just two cheap
    /// aggregate queries (queue depth is already computed for `/health`;
    /// findings-by-severity is a single `GROUP BY`) rather than a dedicated
    /// metrics-collection pipeline — enough to answer "is the queue backing
    /// up" and "what's the finding mix" without new infrastructure.
    pub async fn metrics_snapshot(&self) -> Result<MetricsSnapshot> {
        let queue = self.queue_stats().await?;

        let rows = sqlx::query(
            r#"
            SELECT severity, COUNT(*) AS n
            FROM scan_findings
            GROUP BY severity;
            "#,
        )
        .fetch_all(&self.pool)
        .await?;

        let findings_by_severity = rows
            .into_iter()
            .map(|row| {
                let severity: String = row.try_get("severity")?;
                let n: i64 = row.try_get("n")?;
                Ok((severity, n))
            })
            .collect::<Result<Vec<_>>>()?;

        Ok(MetricsSnapshot {
            queue,
            findings_by_severity,
        })
    }

    pub async fn mark_running(&self, scan_id: Uuid) -> Result<()> {
        sqlx::query(
            r#"
            UPDATE scan_runs
            SET status = 'running',
                error_message = NULL,
                progress_phase = 'starting',
                progress_message = 'Worker claimed scan',
                last_progress_at = now(),
                started_at = COALESCE(started_at, now()),
                updated_at = now()
            WHERE id = $1 AND status != 'canceled';
            "#,
        )
        .bind(scan_id)
        .execute(&self.pool)
        .await?;
        Ok(())
    }

    /// Claims the oldest eligible queued job for `worker_id`, starting its
    /// lease (`heartbeat_at = now()`) and counting the attempt. The caller
    /// must keep the lease alive with [`Database::heartbeat`].
    pub async fn claim_next_job(
        &self,
        engines: &[String],
        worker_id: &str,
        credential_key: Option<&[u8; crate::crypto::KEY_LEN]>,
    ) -> Result<Option<ScanJobRecord>> {
        let Some(row) = sqlx::query(
            r#"
            WITH next_job AS (
                SELECT id
                FROM scan_runs sr
                WHERE status = 'queued'
                  AND (cardinality($1::text[]) = 0 OR scan_engine = ANY($1::text[]))
                  AND NOT EXISTS (
                      SELECT 1 FROM scan_runs running
                      WHERE running.target_url = sr.target_url
                        AND running.status = 'running'
                  )
                ORDER BY queued_at ASC NULLS FIRST, created_at ASC
                FOR UPDATE SKIP LOCKED
                LIMIT 1
            )
            UPDATE scan_runs
            SET status = 'running',
                error_message = NULL,
                progress_percent = GREATEST(progress_percent, 1),
                progress_phase = 'starting',
                progress_message = 'Worker claimed scan',
                last_progress_at = now(),
                started_at = COALESCE(started_at, now()),
                worker_id = $2,
                heartbeat_at = now(),
                attempt_count = scan_runs.attempt_count + 1,
                updated_at = now()
            FROM next_job
            WHERE scan_runs.id = next_job.id
            RETURNING scan_runs.id, scan_runs.target_url, scan_runs.status,
                      scan_runs.active_checks, scan_runs.max_pages, scan_runs.authorized,
                      scan_runs.custom_headers, scan_runs.login_config,
                      scan_runs.custom_headers_enc, scan_runs.login_config_enc,
                      scan_runs.secondary_login_config, scan_runs.secondary_login_config_enc,
                      scan_runs.scan_engine, scan_runs.engagement_id, scan_runs.attempt_count;
            "#,
        )
        .bind(engines)
        .bind(sanitize_text(worker_id))
        .fetch_optional(&self.pool)
        .await?
        else {
            return Ok(None);
        };

        let job_id: Uuid = row.try_get("id")?;

        let decoded = (|| -> Result<DecodedJobCredentials> {
            let custom_headers = match row.try_get::<Option<String>, _>("custom_headers_enc")? {
                Some(enc) => {
                    let key = credential_key.context(
                        "scan job has encrypted custom_headers but no RULESCAN_CREDENTIAL_KEY is configured",
                    )?;
                    let value = crate::crypto::decrypt_json(key, &enc)
                        .context("failed to decrypt custom_headers")?;
                    serde_json::from_value(value).context("decrypted custom_headers is not valid")?
                }
                None => row
                    .try_get::<sqlx::types::Json<HashMap<String, String>>, _>("custom_headers")
                    .map(|j| j.0)
                    .unwrap_or_default(),
            };

            // The worker needs the real credentials to perform the login
            // itself, so login_config is decrypted (or, for rows written
            // before encryption was configured, read verbatim) with its
            // password intact.
            let login = match row.try_get::<Option<String>, _>("login_config_enc")? {
                Some(enc) => {
                    let key = credential_key.context(
                        "scan job has encrypted login_config but no RULESCAN_CREDENTIAL_KEY is configured",
                    )?;
                    let value = crate::crypto::decrypt_json(key, &enc)
                        .context("failed to decrypt login_config")?;
                    Some(
                        serde_json::from_value(value)
                            .context("decrypted login_config is not valid")?,
                    )
                }
                None => row
                    .try_get::<Option<sqlx::types::Json<LoginConfig>>, _>(
                        "login_config",
                    )
                    .ok()
                    .flatten()
                    .map(|j| j.0),
            };

            let secondary_login = match row.try_get::<Option<String>, _>("secondary_login_config_enc")? {
                Some(enc) => {
                    let key = credential_key.context(
                        "scan job has encrypted secondary_login_config but no RULESCAN_CREDENTIAL_KEY is configured",
                    )?;
                    let value = crate::crypto::decrypt_json(key, &enc)
                        .context("failed to decrypt secondary_login_config")?;
                    Some(
                        serde_json::from_value(value)
                            .context("decrypted secondary_login_config is not valid")?,
                    )
                }
                None => row
                    .try_get::<Option<sqlx::types::Json<LoginConfig>>, _>(
                        "secondary_login_config",
                    )
                    .ok()
                    .flatten()
                    .map(|j| j.0),
            };

            Ok((custom_headers, login, secondary_login))
        })();

        let (custom_headers, login, secondary_login) = match decoded {
            Ok(value) => value,
            Err(error) => {
                let message = format!("Worker error: {error:#}");
                tracing::error!(scan_id = %job_id, error = %error, "failed to decode scan job credentials");
                self.mark_failed(job_id, worker_id, &message).await?;
                return Ok(None);
            }
        };

        Ok(Some(ScanJobRecord {
            id: job_id,
            target_url: row.try_get("target_url")?,
            status: row.try_get("status")?,
            authorized: row.try_get("authorized")?,
            engagement_id: row.try_get("engagement_id")?,
            attempt_count: row.try_get("attempt_count")?,
            options: ScanOptions {
                active_checks: row.try_get("active_checks")?,
                max_pages: row.try_get::<i32, _>("max_pages")? as usize,
                engine: row.try_get("scan_engine")?,
                custom_headers,
                login,
                secondary_login,
            },
        }))
    }

    /// Renews the lease on a running job. Returns `false` when `worker_id`
    /// no longer owns it (it was requeued after a missed heartbeat, canceled,
    /// or finished): the caller must stop working on it and write nothing.
    pub async fn heartbeat(&self, scan_id: Uuid, worker_id: &str) -> Result<bool> {
        let result = sqlx::query(
            r#"
            UPDATE scan_runs
            SET heartbeat_at = now()
            WHERE id = $1 AND worker_id = $2 AND status = 'running';
            "#,
        )
        .bind(scan_id)
        .bind(worker_id)
        .execute(&self.pool)
        .await?;
        Ok(result.rows_affected() > 0)
    }

    /// Hands a running job back to the queue without using up an attempt.
    /// Returns `false` if `worker_id` had already lost the lease.
    pub async fn release_job(&self, scan_id: Uuid, worker_id: &str, reason: &str) -> Result<bool> {
        let message = truncate(reason, 1000);
        let result = sqlx::query(
            r#"
            UPDATE scan_runs
            SET status = 'queued',
                worker_id = NULL,
                heartbeat_at = NULL,
                attempt_count = GREATEST(attempt_count - 1, 0),
                progress_percent = 0,
                progress_phase = 'queued',
                progress_message = $3,
                pages_seen = 0,
                error_message = NULL,
                started_at = NULL,
                queued_at = now(),
                last_progress_at = now(),
                updated_at = now()
            WHERE id = $1 AND worker_id = $2 AND status = 'running';
            "#,
        )
        .bind(scan_id)
        .bind(worker_id)
        .bind(&message)
        .execute(&self.pool)
        .await?;
        let released = result.rows_affected() > 0;
        if released {
            self.insert_progress_event(scan_id, "queued", 0, 0, 0, &message)
                .await?;
        }
        Ok(released)
    }

    pub async fn recover_lost_jobs(&self, policy: LostJobPolicy) -> Result<LostJobSweep> {
        let mut sweep = LostJobSweep::default();

        let aged_out = sqlx::query(
            r#"
            UPDATE scan_runs
            SET status = 'failed',
                progress_phase = 'failed',
                progress_message = $2,
                error_message = $2,
                last_progress_at = now(),
                finished_at = now(),
                updated_at = now(),
                progress_percent = LEAST(GREATEST(progress_percent, 1), 99)
            WHERE status = 'running'
              AND heartbeat_at IS NULL
              AND COALESCE(queued_at, created_at) < now() - ($1 * INTERVAL '1 second')
            RETURNING id, progress_message;
            "#,
        )
        .bind(policy.legacy_max_age_since_queued_secs)
        .bind("Scan exceeded the maximum job age without a worker heartbeat")
        .fetch_all(&self.pool)
        .await?;
        sweep.dead_lettered += aged_out.len() as u64;
        self.record_sweep_events(&aged_out, "failed", 100).await?;

        const LOST: &str = r#"
            status = 'running'
            AND (
                (heartbeat_at IS NOT NULL
                    AND heartbeat_at < now() - ($1 * INTERVAL '1 second'))
                OR (heartbeat_at IS NULL
                    AND COALESCE(last_progress_at, started_at, updated_at, created_at)
                        < now() - ($2 * INTERVAL '1 second'))
            )
        "#;

        let requeued = sqlx::query(&format!(
            r#"
            UPDATE scan_runs
            SET status = 'queued',
                worker_id = NULL,
                heartbeat_at = NULL,
                progress_percent = 0,
                progress_phase = 'queued',
                progress_message = format(
                    'Worker lost (no heartbeat); requeued for attempt %s of %s',
                    attempt_count + 1, $3::int
                ),
                pages_seen = 0,
                error_message = NULL,
                started_at = NULL,
                queued_at = now(),
                last_progress_at = now(),
                updated_at = now()
            WHERE {LOST} AND attempt_count < $3
            RETURNING id, progress_message;
            "#
        ))
        .bind(policy.heartbeat_stale_secs)
        .bind(policy.legacy_progress_stale_secs)
        .bind(policy.max_attempts)
        .fetch_all(&self.pool)
        .await?;
        sweep.requeued += requeued.len() as u64;
        self.record_sweep_events(&requeued, "queued", 0).await?;

        let dead = sqlx::query(&format!(
            r#"
            UPDATE scan_runs
            SET status = 'failed',
                progress_phase = 'failed',
                progress_message = format(
                    'Worker lost on attempt %s of %s; giving up (dead-lettered)',
                    attempt_count, $3::int
                ),
                error_message = format(
                    'Worker lost on attempt %s of %s; giving up (dead-lettered)',
                    attempt_count, $3::int
                ),
                last_progress_at = now(),
                finished_at = now(),
                updated_at = now(),
                progress_percent = LEAST(GREATEST(progress_percent, 1), 99)
            WHERE {LOST} AND attempt_count >= $3
            RETURNING id, progress_message;
            "#
        ))
        .bind(policy.heartbeat_stale_secs)
        .bind(policy.legacy_progress_stale_secs)
        .bind(policy.max_attempts)
        .fetch_all(&self.pool)
        .await?;
        sweep.dead_lettered += dead.len() as u64;
        self.record_sweep_events(&dead, "failed", 100).await?;

        Ok(sweep)
    }

    async fn record_sweep_events(
        &self,
        rows: &[sqlx::postgres::PgRow],
        phase: &str,
        percent: i32,
    ) -> Result<()> {
        for row in rows {
            let scan_id: Uuid = row.try_get("id")?;
            let message: Option<String> = row.try_get("progress_message")?;
            self.insert_progress_event(
                scan_id,
                phase,
                percent,
                0,
                0,
                message.as_deref().unwrap_or(phase),
            )
            .await?;
        }
        Ok(())
    }

    pub async fn fail_stale_queued_jobs(&self, stale_secs: i64) -> Result<u64> {
        let message = "Queued job expired before a worker claimed it";
        let rows = sqlx::query(
            r#"
            UPDATE scan_runs
            SET status = 'failed',
                progress_phase = 'failed',
                progress_message = $2,
                error_message = $2,
                last_progress_at = now(),
                finished_at = now(),
                updated_at = now()
            WHERE status = 'queued'
              AND COALESCE(queued_at, created_at) < now() - ($1 * INTERVAL '1 second')
            RETURNING id;
            "#,
        )
        .bind(stale_secs)
        .bind(message)
        .fetch_all(&self.pool)
        .await?;

        for row in &rows {
            let scan_id: Uuid = row.try_get("id")?;
            self.insert_progress_event(scan_id, "failed", 100, 0, 0, message)
                .await?;
        }

        Ok(rows.len() as u64)
    }

    /// Nulls out live credential material (`custom_headers`/`login_config`/
    /// `secondary_login_config` and their `_enc` counterparts) on finished
    /// scan runs older than `retention_days`. Auth material is only ever
    /// needed while a job is queued/running for the worker to replay it —
    /// keeping a client's cookies/bearer tokens/login password encrypted
    /// forever after the engagement is done is unnecessary retained risk.
    /// Only touches rows in a terminal state (`completed`/`failed`/
    /// `canceled`) with a `finished_at`, so a job that's still queued or
    /// running can never have its credentials purged out from under it.
    pub async fn purge_expired_credentials(&self, retention_days: i64) -> Result<u64> {
        let rows = sqlx::query(
            r#"
            UPDATE scan_runs
            SET custom_headers = '{}'::jsonb,
                custom_headers_enc = NULL,
                login_config = NULL,
                login_config_enc = NULL,
                secondary_login_config = NULL,
                secondary_login_config_enc = NULL,
                updated_at = now()
            WHERE status IN ('completed', 'failed', 'canceled')
              AND finished_at IS NOT NULL
              AND finished_at < now() - ($1 * INTERVAL '1 day')
              AND (
                  custom_headers <> '{}'::jsonb
                  OR custom_headers_enc IS NOT NULL
                  OR login_config IS NOT NULL
                  OR login_config_enc IS NOT NULL
                  OR secondary_login_config IS NOT NULL
                  OR secondary_login_config_enc IS NOT NULL
              )
            RETURNING id;
            "#,
        )
        .bind(retention_days)
        .fetch_all(&self.pool)
        .await?;

        for row in &rows {
            let scan_id: Uuid = row.try_get("id")?;
            self.record_audit_event(
                Some(scan_id),
                None,
                "scan.credentials_purged",
                serde_json::json!({ "retentionDays": retention_days }),
            )
            .await?;
        }

        Ok(rows.len() as u64)
    }

    pub async fn cancel_scan(&self, scan_id: Uuid, reason: &str) -> Result<bool> {
        let message = truncate(reason, 1000);
        let result = sqlx::query(
            r#"
            UPDATE scan_runs
            SET status = 'canceled',
                progress_percent = LEAST(GREATEST(progress_percent, 0), 99),
                progress_phase = 'canceled',
                progress_message = $2,
                error_message = NULL,
                last_progress_at = now(),
                finished_at = now(),
                updated_at = now()
            WHERE id = $1 AND status IN ('queued', 'running');
            "#,
        )
        .bind(scan_id)
        .bind(&message)
        .execute(&self.pool)
        .await?;

        let canceled = result.rows_affected() > 0;
        if canceled {
            self.insert_progress_event(scan_id, "canceled", 100, 0, 0, &message)
                .await?;
        }
        Ok(canceled)
    }

    pub async fn is_scan_canceled(&self, scan_id: Uuid) -> Result<bool> {
        let Some(row) = sqlx::query("SELECT status FROM scan_runs WHERE id = $1;")
            .bind(scan_id)
            .fetch_optional(&self.pool)
            .await?
        else {
            return Ok(false);
        };

        Ok(row.try_get::<String, _>("status")? == "canceled")
    }

    /// Returns `false` when `worker_id` no longer holds a running lease on the
    /// job (it was canceled or handed to another worker), and writes nothing.
    pub async fn mark_failed(&self, scan_id: Uuid, worker_id: &str, error: &str) -> Result<bool> {
        let message = truncate(error, 2000);
        let result = sqlx::query(
            r#"
            UPDATE scan_runs
            SET status = 'failed',
                error_message = $2,
                progress_phase = 'failed',
                progress_message = $2,
                last_progress_at = now(),
                finished_at = now(),
                updated_at = now()
            WHERE id = $1 AND worker_id = $3 AND status = 'running';
            "#,
        )
        .bind(scan_id)
        .bind(&message)
        .bind(worker_id)
        .execute(&self.pool)
        .await?;
        let recorded = result.rows_affected() > 0;
        if recorded {
            self.insert_progress_event(scan_id, "failed", 100, 0, 0, &message)
                .await?;
        }
        Ok(recorded)
    }

    pub async fn update_scan_progress(
        &self,
        scan_id: Uuid,
        phase: &str,
        percent: i32,
        pages_seen: i32,
        estimated_total_pages: i32,
        message: &str,
    ) -> Result<()> {
        let phase = sanitize_text(phase);
        let message = truncate(message, 1000);
        let percent = percent.clamp(0, 99);
        let pages_seen = pages_seen.max(0);
        let estimated_total_pages = estimated_total_pages.max(0);

        let update_result = sqlx::query(
            r#"
            UPDATE scan_runs
            SET progress_percent = LEAST(GREATEST($2, 0), 99),
                progress_phase = $3,
                pages_seen = GREATEST($4, 0),
                estimated_total_pages = GREATEST($5, 0),
                progress_message = $6,
                last_progress_at = now(),
                updated_at = now()
            WHERE id = $1 AND status IN ('queued', 'running');
            "#,
        )
        .bind(scan_id)
        .bind(percent)
        .bind(&phase)
        .bind(pages_seen)
        .bind(estimated_total_pages)
        .bind(&message)
        .execute(&self.pool)
        .await?;
        if update_result.rows_affected() == 0 {
            return Ok(());
        }
        self.insert_progress_event(
            scan_id,
            &phase,
            percent,
            pages_seen,
            estimated_total_pages,
            &message,
        )
        .await?;
        Ok(())
    }

    async fn insert_progress_event(
        &self,
        scan_id: Uuid,
        phase: &str,
        percent: i32,
        pages_seen: i32,
        estimated_total_pages: i32,
        message: &str,
    ) -> Result<()> {
        sqlx::query(
            r#"
            INSERT INTO scan_progress_events (
                id, scan_id, phase, percent, pages_seen, estimated_total_pages, message, created_at
            )
            VALUES ($1, $2, $3, $4, $5, $6, $7, now());
            "#,
        )
        .bind(Uuid::new_v4())
        .bind(scan_id)
        .bind(sanitize_text(phase))
        .bind(percent.clamp(0, 100))
        .bind(pages_seen.max(0))
        .bind(estimated_total_pages.max(0))
        .bind(truncate(message, 1000))
        .execute(&self.pool)
        .await?;
        Ok(())
    }

    /// Same lease rule as [`Database::mark_failed`].
    pub async fn complete_scan(&self, report: &ScanReport, worker_id: &str) -> Result<bool> {
        let scan_id = report
            .scan_id
            .as_deref()
            .and_then(|id| Uuid::parse_str(id).ok())
            .context("completed report is missing a valid scan_id")?;
        let started_at = parse_rfc3339(&report.started_at)?;
        let finished_at = parse_rfc3339(&report.finished_at)?;
        let counts = SeverityCounts::from_findings(&report.findings);
        let pages = sanitize_pages(&report.pages);
        let findings = sanitize_findings(&report.findings);
        let pages_json = serde_json::to_value(&pages)?;

        let mut tx = self.pool.begin().await?;
        let update_result = sqlx::query(
            r#"
            UPDATE scan_runs
            SET target_url = $2,
                status = 'completed',
                active_checks = $3,
                max_pages = $4,
                scan_engine = $13,
                finding_count = $5,
                critical_count = $6,
                high_count = $7,
                medium_count = $8,
                low_count = $9,
                pages = $10,
                progress_percent = 100,
                progress_phase = 'completed',
                pages_seen = $14,
                estimated_total_pages = $4,
                progress_message = 'Scan completed',
                last_progress_at = now(),
                error_message = NULL,
                started_at = $11,
                finished_at = $12,
                updated_at = now()
            WHERE id = $1 AND worker_id = $15 AND status = 'running';
            "#,
        )
        .bind(scan_id)
        .bind(sanitize_text(&report.target))
        .bind(report.options.active_checks)
        .bind(report.options.max_pages as i32)
        .bind(findings.len() as i32)
        .bind(counts.critical)
        .bind(counts.high)
        .bind(counts.medium)
        .bind(counts.low)
        .bind(pages_json)
        .bind(started_at)
        .bind(finished_at)
        .bind(sanitize_text(&report.options.engine))
        .bind(pages.len() as i32)
        .bind(worker_id)
        .execute(&mut *tx)
        .await?;

        if update_result.rows_affected() == 0 {
            tx.rollback().await?;
            return Ok(false);
        }

        sqlx::query("DELETE FROM scan_pages WHERE scan_id = $1")
            .bind(scan_id)
            .execute(&mut *tx)
            .await?;
        sqlx::query("DELETE FROM scan_findings WHERE scan_id = $1")
            .bind(scan_id)
            .execute(&mut *tx)
            .await?;

        for page in &pages {
            sqlx::query(
                r#"
                INSERT INTO scan_pages (id, scan_id, url, status, title, links, forms)
                VALUES ($1, $2, $3, $4, $5, $6, $7);
                "#,
            )
            .bind(Uuid::new_v4())
            .bind(scan_id)
            .bind(&page.url)
            .bind(page.status as i32)
            .bind(&page.title)
            .bind(page.links as i32)
            .bind(page.forms as i32)
            .execute(&mut *tx)
            .await?;
        }

        for finding in &findings {
            sqlx::query(
                r#"
                INSERT INTO scan_findings (
                    id, scan_id, finding_id, title, severity, confidence, url,
                    parameter, location, evidence, remediation, reference_urls,
                    evidence_request, evidence_response
                )
                VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12, $13, $14);
                "#,
            )
            .bind(Uuid::new_v4())
            .bind(scan_id)
            .bind(&finding.id)
            .bind(&finding.title)
            .bind(&finding.severity)
            .bind(&finding.confidence)
            .bind(&finding.url)
            .bind(&finding.parameter)
            .bind(&finding.location)
            .bind(&finding.evidence)
            .bind(&finding.remediation)
            .bind(serde_json::to_value(&finding.references)?)
            .bind(&finding.evidence_request)
            .bind(&finding.evidence_response)
            .execute(&mut *tx)
            .await?;
        }

        tx.commit().await?;
        self.insert_progress_event(
            scan_id,
            "completed",
            100,
            pages.len() as i32,
            report.options.max_pages as i32,
            "Scan completed",
        )
        .await?;
        Ok(true)
    }

    pub async fn append_scan_findings(
        &self,
        scan_id: Uuid,
        findings: &[ScanFinding],
        source: ExternalEvidenceSourceDraft<'_>,
    ) -> Result<ExternalEvidenceImportOutcome> {
        let findings = sanitize_findings(findings);
        let source_id = Uuid::new_v4();
        if findings.is_empty() {
            return Ok(ExternalEvidenceImportOutcome {
                source_id: source_id.to_string(),
                inserted_findings: 0,
            });
        }
        let warnings = sanitize_string_slice(source.warnings);
        let tool_id = source
            .tool_id
            .map(sanitize_text)
            .filter(|value| !value.trim().is_empty())
            .unwrap_or_else(|| "external".to_string());
        let tool_name = source
            .tool_name
            .map(sanitize_text)
            .filter(|value| !value.trim().is_empty())
            .unwrap_or_else(|| "External Evidence".to_string());
        let file_name = source
            .file_name
            .map(sanitize_text)
            .filter(|value| !value.trim().is_empty());
        let created_by = sanitize_optional_str(source.created_by);

        let mut tx = self.pool.begin().await?;
        let exists = sqlx::query("SELECT id FROM scan_runs WHERE id = $1")
            .bind(scan_id)
            .fetch_optional(&mut *tx)
            .await?;
        if exists.is_none() {
            tx.rollback().await?;
            return Ok(ExternalEvidenceImportOutcome {
                source_id: source_id.to_string(),
                inserted_findings: 0,
            });
        }

        let existing_rows = sqlx::query(
            r#"
            SELECT finding_id, url, parameter, location
            FROM scan_findings
            WHERE scan_id = $1;
            "#,
        )
        .bind(scan_id)
        .fetch_all(&mut *tx)
        .await?;
        let mut seen = existing_rows
            .into_iter()
            .map(|row| {
                let finding_id: String = row.try_get("finding_id")?;
                let url: String = row.try_get("url")?;
                let parameter: Option<String> = row.try_get("parameter")?;
                let location: String = row.try_get("location")?;
                Ok(aggregated_finding_key(
                    &finding_id,
                    &url,
                    parameter.as_deref(),
                    &location,
                ))
            })
            .collect::<std::result::Result<HashSet<_>, sqlx::Error>>()?;

        let mut inserted = 0usize;
        let mut inserted_finding_ids = Vec::new();
        for finding in &findings {
            let key = aggregated_finding_key(
                &finding.id,
                &finding.url,
                finding.parameter.as_deref(),
                &finding.location,
            );
            if !seen.insert(key) {
                continue;
            }
            let finding_row_id = Uuid::new_v4();

            sqlx::query(
                r#"
                INSERT INTO scan_findings (
                    id, scan_id, finding_id, title, severity, confidence, url,
                    parameter, location, evidence, remediation, reference_urls,
                    evidence_request, evidence_response
                )
                VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12, $13, $14);
                "#,
            )
            .bind(finding_row_id)
            .bind(scan_id)
            .bind(&finding.id)
            .bind(&finding.title)
            .bind(&finding.severity)
            .bind(&finding.confidence)
            .bind(&finding.url)
            .bind(&finding.parameter)
            .bind(&finding.location)
            .bind(&finding.evidence)
            .bind(&finding.remediation)
            .bind(serde_json::to_value(&finding.references)?)
            .bind(&finding.evidence_request)
            .bind(&finding.evidence_response)
            .execute(&mut *tx)
            .await?;
            inserted += 1;
            inserted_finding_ids.push(finding_row_id);
        }

        sqlx::query(
            r#"
            INSERT INTO scan_external_evidence_sources (
                id, scan_id, tool_id, tool_name, file_name, submitted_finding_count,
                inserted_finding_count, warning_count, warnings, created_by, created_at
            )
            VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, now());
            "#,
        )
        .bind(source_id)
        .bind(scan_id)
        .bind(&tool_id)
        .bind(&tool_name)
        .bind(&file_name)
        .bind(findings.len() as i32)
        .bind(inserted as i32)
        .bind(warnings.len() as i32)
        .bind(serde_json::to_value(&warnings)?)
        .bind(&created_by)
        .execute(&mut *tx)
        .await?;

        for finding_row_id in inserted_finding_ids {
            sqlx::query(
                r#"
                INSERT INTO scan_external_evidence_findings (source_id, finding_id)
                VALUES ($1, $2)
                ON CONFLICT DO NOTHING;
                "#,
            )
            .bind(source_id)
            .bind(finding_row_id)
            .execute(&mut *tx)
            .await?;
        }

        sqlx::query(
            r#"
            UPDATE scan_runs
            SET finding_count = (SELECT COUNT(*)::int FROM scan_findings WHERE scan_id = $1),
                critical_count = (
                    SELECT COUNT(*)::int FROM scan_findings
                    WHERE scan_id = $1 AND lower(severity) = 'critical'
                ),
                high_count = (
                    SELECT COUNT(*)::int FROM scan_findings
                    WHERE scan_id = $1 AND lower(severity) = 'high'
                ),
                medium_count = (
                    SELECT COUNT(*)::int FROM scan_findings
                    WHERE scan_id = $1 AND lower(severity) = 'medium'
                ),
                low_count = (
                    SELECT COUNT(*)::int FROM scan_findings
                    WHERE scan_id = $1 AND lower(severity) = 'low'
                ),
                updated_at = now()
            WHERE id = $1;
            "#,
        )
        .bind(scan_id)
        .execute(&mut *tx)
        .await?;

        tx.commit().await?;
        Ok(ExternalEvidenceImportOutcome {
            source_id: source_id.to_string(),
            inserted_findings: inserted,
        })
    }

    pub async fn pending_jobs(&self, limit: i64) -> Result<Vec<Uuid>> {
        let rows = sqlx::query(
            r#"
            SELECT id
            FROM scan_runs
            WHERE status IN ('queued', 'running')
            ORDER BY created_at ASC
            LIMIT $1;
            "#,
        )
        .bind(limit)
        .fetch_all(&self.pool)
        .await?;

        rows.into_iter()
            .map(|row| row.try_get("id").map_err(Into::into))
            .collect()
    }

    pub async fn list_scans(&self, limit: i64) -> Result<Vec<ScanRunSummary>> {
        let rows = sqlx::query(
            r#"
            SELECT id, target_url, created_by, engagement_id, customer_name, engagement_name,
                   authorized_by, status, scan_engine, active_checks, max_pages,
                   progress_percent, progress_phase, pages_seen, estimated_total_pages,
                   progress_message, last_progress_at, finding_count, critical_count,
                   high_count, medium_count, low_count, error_message, started_at,
                   finished_at, queued_at, created_at, updated_at
            FROM scan_runs
            ORDER BY created_at DESC
            LIMIT $1;
            "#,
        )
        .bind(limit)
        .fetch_all(&self.pool)
        .await?;

        rows.into_iter().map(row_to_scan_run_summary).collect()
    }

    pub async fn list_scans_for_engagement(
        &self,
        engagement_id: Uuid,
    ) -> Result<Vec<ScanRunSummary>> {
        let rows = sqlx::query(
            r#"
            SELECT id, target_url, created_by, engagement_id, customer_name, engagement_name,
                   authorized_by, status, scan_engine, active_checks, max_pages,
                   progress_percent, progress_phase, pages_seen, estimated_total_pages,
                   progress_message, last_progress_at, finding_count, critical_count,
                   high_count, medium_count, low_count, error_message, started_at,
                   finished_at, queued_at, created_at, updated_at
            FROM scan_runs
            WHERE engagement_id = $1
            ORDER BY created_at DESC;
            "#,
        )
        .bind(engagement_id)
        .fetch_all(&self.pool)
        .await?;

        rows.into_iter().map(row_to_scan_run_summary).collect()
    }

    pub async fn get_engagement(&self, engagement_id: Uuid) -> Result<Option<EngagementSummary>> {
        let Some(row) = sqlx::query(
            r#"
            SELECT e.id, e.customer_name, e.engagement_name, e.authorized_by, e.scope_hosts,
                   e.status, e.notes, e.created_at, e.updated_at,
                   COUNT(sr.id) AS scan_count,
                   COALESCE(SUM(sr.finding_count), 0) AS total_findings
            FROM engagements e
            LEFT JOIN scan_runs sr ON sr.engagement_id = e.id
            WHERE e.id = $1
            GROUP BY e.id;
            "#,
        )
        .bind(engagement_id)
        .fetch_optional(&self.pool)
        .await?
        else {
            return Ok(None);
        };
        Ok(Some(row_to_engagement_summary(row)?))
    }

    /// Every finding across every scan run in this engagement, collapsed by
    /// (rule, url, parameter/location) so a bug that recurs across repeat
    /// scans of the same target shows up once with an occurrence count,
    /// instead of once per scan.
    pub async fn get_engagement_findings(
        &self,
        engagement_id: Uuid,
    ) -> Result<Vec<AggregatedFinding>> {
        let rows = sqlx::query(
            r#"
            SELECT sf.id AS row_id, sf.finding_id, sf.title, sf.severity, sf.confidence, sf.url,
                   sf.parameter, sf.location, sf.evidence, sf.remediation, sf.reference_urls,
                   sf.workflow_status, sf.assignee, sf.remediation_notes, sf.fixed_at,
                   sf.retest_status, sf.evidence_request, sf.evidence_response,
                   sf.scan_id, sr.created_at AS scan_created_at
            FROM scan_findings sf
            JOIN scan_runs sr ON sr.id = sf.scan_id
            WHERE sr.engagement_id = $1
            ORDER BY sr.created_at ASC;
            "#,
        )
        .bind(engagement_id)
        .fetch_all(&self.pool)
        .await?;

        let mut order: Vec<String> = Vec::new();
        let mut by_key: std::collections::HashMap<String, AggregatedFinding> =
            std::collections::HashMap::new();

        for row in rows {
            let finding_id: String = row.try_get("finding_id")?;
            let row_id: Uuid = row.try_get("row_id")?;
            let url: String = row.try_get("url")?;
            let parameter: Option<String> = row.try_get("parameter")?;
            let location: String = row.try_get("location")?;
            let scan_id: Uuid = row.try_get("scan_id")?;
            let scan_created_at = format_timestamp(row.try_get("scan_created_at")?);
            let refs_value: Value = row.try_get("reference_urls")?;

            let key = aggregated_finding_key(&finding_id, &url, parameter.as_deref(), &location);

            match by_key.get_mut(&key) {
                Some(existing) => {
                    existing.occurrence_count += 1;
                    existing.last_seen_at = scan_created_at.clone();
                    if !existing.scan_ids.contains(&scan_id.to_string()) {
                        existing.scan_ids.push(scan_id.to_string());
                    }
                    // Overwrite representative fields with this (newer, since
                    // rows are ASC by scan date) occurrence's data.
                    existing.instance_id = row_id.to_string();
                    existing.instance_scan_id = scan_id.to_string();
                    existing.title = row.try_get("title")?;
                    existing.severity = row.try_get("severity")?;
                    existing.confidence = row.try_get("confidence")?;
                    existing.evidence = row.try_get("evidence")?;
                    existing.remediation = row.try_get("remediation")?;
                    existing.references = serde_json::from_value(refs_value).unwrap_or_default();
                    existing.workflow_status = row.try_get("workflow_status")?;
                    existing.assignee = row.try_get("assignee")?;
                    existing.remediation_notes = row.try_get("remediation_notes")?;
                    existing.fixed_at = format_optional(row.try_get("fixed_at")?);
                    existing.retest_status = row.try_get("retest_status")?;
                    existing.evidence_request = row.try_get("evidence_request")?;
                    existing.evidence_response = row.try_get("evidence_response")?;
                }
                None => {
                    order.push(key.clone());
                    by_key.insert(
                        key,
                        AggregatedFinding {
                            id: finding_id,
                            instance_id: row_id.to_string(),
                            instance_scan_id: scan_id.to_string(),
                            title: row.try_get("title")?,
                            severity: row.try_get("severity")?,
                            confidence: row.try_get("confidence")?,
                            url,
                            parameter,
                            location,
                            evidence: row.try_get("evidence")?,
                            remediation: row.try_get("remediation")?,
                            references: serde_json::from_value(refs_value).unwrap_or_default(),
                            workflow_status: row.try_get("workflow_status")?,
                            assignee: row.try_get("assignee")?,
                            remediation_notes: row.try_get("remediation_notes")?,
                            fixed_at: format_optional(row.try_get("fixed_at")?),
                            retest_status: row.try_get("retest_status")?,
                            evidence_request: row.try_get("evidence_request")?,
                            evidence_response: row.try_get("evidence_response")?,
                            occurrence_count: 1,
                            first_seen_at: scan_created_at.clone(),
                            last_seen_at: scan_created_at,
                            scan_ids: vec![scan_id.to_string()],
                            comparison_status: None,
                        },
                    );
                }
            }
        }

        let mut findings: Vec<AggregatedFinding> = order
            .into_iter()
            .filter_map(|key| by_key.remove(&key))
            .collect();

        let completed_scan_ids: Vec<Uuid> = sqlx::query(
            r#"
            SELECT id FROM scan_runs
            WHERE engagement_id = $1 AND status = 'completed'
            ORDER BY created_at ASC;
            "#,
        )
        .bind(engagement_id)
        .fetch_all(&self.pool)
        .await?
        .into_iter()
        .map(|row| row.try_get("id"))
        .collect::<std::result::Result<Vec<Uuid>, _>>()?;

        // Only meaningful with at least two completed scans to compare;
        // with zero or one, every finding is trivially "new" so leave the
        // field unset rather than show a comparison that isn't one.
        if let Some(latest_scan_id) = completed_scan_ids.last().filter(|_| completed_scan_ids.len() >= 2) {
            let latest = latest_scan_id.to_string();
            for finding in &mut findings {
                finding.comparison_status = Some(if !finding.scan_ids.contains(&latest) {
                    "fixed".to_string()
                } else if finding.scan_ids.len() == 1 {
                    "new".to_string()
                } else {
                    "recurring".to_string()
                });
            }
        }

        findings.sort_by(|a, b| {
            severity_rank(&b.severity)
                .cmp(&severity_rank(&a.severity))
                .then_with(|| b.occurrence_count.cmp(&a.occurrence_count))
                .then_with(|| a.title.cmp(&b.title))
        });
        Ok(findings)
    }

    /// Returns one page of engagements plus the total count across all
    /// pages (via `COUNT(*) OVER()`, evaluated after the `GROUP BY` so it
    /// reflects distinct engagements, not scan-run rows — unaffected by
    /// `LIMIT`/`OFFSET`, which Postgres applies last).
    pub async fn list_engagements(&self, limit: i64, offset: i64) -> Result<(Vec<EngagementSummary>, i64)> {
        self.materialize_orphan_scan_runs().await?;

        let rows = sqlx::query(
            r#"
            SELECT e.id, e.customer_name, e.engagement_name, e.authorized_by, e.scope_hosts,
                   e.status, e.notes, e.created_at, e.updated_at,
                   COUNT(sr.id) AS scan_count,
                   COALESCE(SUM(sr.finding_count), 0) AS total_findings,
                   COUNT(*) OVER() AS total_count
            FROM engagements e
            LEFT JOIN scan_runs sr ON sr.engagement_id = e.id
            GROUP BY e.id
            ORDER BY e.created_at DESC
            LIMIT $1 OFFSET $2;
            "#,
        )
        .bind(limit)
        .bind(offset)
        .fetch_all(&self.pool)
        .await?;

        let total = rows
            .first()
            .map(|row| row.try_get::<i64, _>("total_count"))
            .transpose()?
            .unwrap_or(0);

        let engagements = rows
            .into_iter()
            .map(row_to_engagement_summary)
            .collect::<Result<Vec<_>>>()?;

        Ok((engagements, total))
    }

    async fn materialize_orphan_scan_runs(&self) -> Result<()> {
        let rows = sqlx::query(
            r#"
            SELECT id, target_url, created_by, customer_name, engagement_name,
                   authorized_by, scope_hosts
            FROM scan_runs
            WHERE engagement_id IS NULL
            ORDER BY created_at ASC;
            "#,
        )
        .fetch_all(&self.pool)
        .await?;

        let mut cache: HashMap<String, Uuid> = HashMap::new();
        for row in rows {
            let scan_id: Uuid = row.try_get("id")?;
            let target_url: String = row.try_get("target_url")?;
            let scope_value: Value = row.try_get("scope_hosts")?;
            let scope_hosts = normalize_job_scope_hosts(
                &target_url,
                serde_json::from_value(scope_value).unwrap_or_default(),
            );
            let customer_name = clean_optional_owned(row.try_get("customer_name")?)
                .unwrap_or_else(|| default_job_customer_name(&target_url, &scope_hosts));
            let engagement_name = clean_optional_owned(row.try_get("engagement_name")?)
                .unwrap_or_else(default_job_engagement_name);
            let authorized_by = clean_optional_owned(row.try_get("authorized_by")?);
            let created_by = clean_optional_owned(row.try_get("created_by")?);
            let cache_key = engagement_cache_key(&customer_name, &engagement_name, &scope_hosts);
            let engagement_id = if let Some(id) = cache.get(&cache_key) {
                *id
            } else {
                let id = self
                    .get_or_create_engagement(EngagementDraft {
                        customer_name: customer_name.clone(),
                        engagement_name: engagement_name.clone(),
                        authorized_by: authorized_by.clone(),
                        scope_hosts: scope_hosts.clone(),
                        notes: Some("Auto-created from existing scan history".to_string()),
                        created_by,
                    })
                    .await?;
                cache.insert(cache_key, id);
                id
            };

            sqlx::query(
                r#"
                UPDATE scan_runs
                SET engagement_id = $1,
                    customer_name = COALESCE(NULLIF(customer_name, ''), $2),
                    engagement_name = COALESCE(NULLIF(engagement_name, ''), $3),
                    scope_hosts = $4,
                    updated_at = now()
                WHERE id = $5;
                "#,
            )
            .bind(engagement_id)
            .bind(&customer_name)
            .bind(&engagement_name)
            .bind(serde_json::to_value(&scope_hosts)?)
            .bind(scan_id)
            .execute(&self.pool)
            .await?;
        }

        Ok(())
    }

    pub async fn update_finding_workflow(
        &self,
        scan_id: Uuid,
        finding_id: Uuid,
        update: FindingWorkflowUpdate,
    ) -> Result<Option<StoredScanFinding>> {
        let status = update
            .workflow_status
            .as_deref()
            .map(normalize_workflow_status)
            .transpose()?;
        let fixed_at_sql = if matches!(status.as_deref(), Some("fixed")) {
            "now()"
        } else {
            "fixed_at"
        };
        let statement = format!(
            r#"
            UPDATE scan_findings
            SET workflow_status = COALESCE($3, workflow_status),
                assignee = COALESCE($4, assignee),
                remediation_notes = COALESCE($5, remediation_notes),
                retest_status = COALESCE($6, retest_status),
                fixed_at = {fixed_at_sql}
            WHERE scan_id = $1 AND id = $2
            RETURNING id, finding_id, title, severity, confidence, url, parameter,
                      location, evidence, remediation, reference_urls, workflow_status,
                      assignee, remediation_notes, fixed_at, retest_status,
                      evidence_request, evidence_response;
            "#
        );

        let Some(row) = sqlx::query(&statement)
            .bind(scan_id)
            .bind(finding_id)
            .bind(status)
            .bind(update.assignee)
            .bind(update.remediation_notes)
            .bind(update.retest_status)
            .fetch_optional(&self.pool)
            .await?
        else {
            return Ok(None);
        };

        let refs_value: Value = row.try_get("reference_urls")?;
        Ok(Some(StoredScanFinding {
            id: row.try_get("finding_id")?,
            instance_id: row.try_get::<Uuid, _>("id")?.to_string(),
            title: row.try_get("title")?,
            severity: row.try_get("severity")?,
            confidence: row.try_get("confidence")?,
            url: row.try_get("url")?,
            parameter: row.try_get("parameter")?,
            location: row.try_get("location")?,
            evidence: row.try_get("evidence")?,
            remediation: row.try_get("remediation")?,
            references: serde_json::from_value(refs_value).unwrap_or_default(),
            workflow_status: row.try_get("workflow_status")?,
            assignee: row.try_get("assignee")?,
            remediation_notes: row.try_get("remediation_notes")?,
            fixed_at: format_optional(row.try_get("fixed_at")?),
            retest_status: row.try_get("retest_status")?,
            evidence_request: row.try_get("evidence_request")?,
            evidence_response: row.try_get("evidence_response")?,
        }))
    }

    pub async fn get_scan(&self, scan_id: Uuid) -> Result<Option<StoredScanReport>> {
        let Some(row) = sqlx::query(
            r#"
            SELECT id, target_url, engagement_id, customer_name, engagement_name,
                   authorized_by, scope_hosts, authorized, status, scan_engine, active_checks, max_pages,
                   progress_percent, progress_phase, pages_seen, estimated_total_pages,
                   progress_message, last_progress_at, error_message, pages, started_at,
                   finished_at, queued_at, created_at, updated_at
            FROM scan_runs
            WHERE id = $1;
            "#,
        )
        .bind(scan_id)
        .fetch_optional(&self.pool)
        .await?
        else {
            return Ok(None);
        };

        let page_rows = sqlx::query(
            r#"
            SELECT url, status, title, links, forms
            FROM scan_pages
            WHERE scan_id = $1
            ORDER BY created_at ASC;
            "#,
        )
        .bind(scan_id)
        .fetch_all(&self.pool)
        .await?;

        let mut pages = page_rows
            .into_iter()
            .map(|row| {
                Ok(ScannedPage {
                    url: row.try_get("url")?,
                    status: row.try_get::<i32, _>("status")? as u16,
                    title: row.try_get("title")?,
                    links: row.try_get::<i32, _>("links")? as usize,
                    forms: row.try_get::<i32, _>("forms")? as usize,
                })
            })
            .collect::<Result<Vec<_>, sqlx::Error>>()?;

        if pages.is_empty() {
            let pages_value: Value = row.try_get("pages")?;
            pages = serde_json::from_value(pages_value).unwrap_or_default();
        }

        let finding_rows = sqlx::query(
            r#"
            SELECT id, finding_id, title, severity, confidence, url, parameter,
                   location, evidence, remediation, reference_urls, workflow_status,
                   assignee, remediation_notes, fixed_at, retest_status,
                   evidence_request, evidence_response
            FROM scan_findings
            WHERE scan_id = $1
            ORDER BY
                CASE severity
                    WHEN 'critical' THEN 5
                    WHEN 'high' THEN 4
                    WHEN 'medium' THEN 3
                    WHEN 'low' THEN 2
                    WHEN 'info' THEN 1
                    ELSE 0
                END DESC,
                title ASC;
            "#,
        )
        .bind(scan_id)
        .fetch_all(&self.pool)
        .await?;

        let findings = finding_rows
            .into_iter()
            .map(|row| {
                let refs_value: Value = row.try_get("reference_urls")?;
                let references = serde_json::from_value(refs_value).unwrap_or_default();
                Ok(StoredScanFinding {
                    id: row.try_get("finding_id")?,
                    instance_id: row.try_get::<Uuid, _>("id")?.to_string(),
                    title: row.try_get("title")?,
                    severity: row.try_get("severity")?,
                    confidence: row.try_get("confidence")?,
                    url: row.try_get("url")?,
                    parameter: row.try_get("parameter")?,
                    location: row.try_get("location")?,
                    evidence: row.try_get("evidence")?,
                    remediation: row.try_get("remediation")?,
                    references,
                    workflow_status: row.try_get("workflow_status")?,
                    assignee: row.try_get("assignee")?,
                    remediation_notes: row.try_get("remediation_notes")?,
                    fixed_at: format_optional(row.try_get("fixed_at")?),
                    retest_status: row.try_get("retest_status")?,
                    evidence_request: row.try_get("evidence_request")?,
                    evidence_response: row.try_get("evidence_response")?,
                })
            })
            .collect::<Result<Vec<_>, sqlx::Error>>()?;

        let source_rows = sqlx::query(
            r#"
            SELECT id, tool_id, tool_name, file_name, submitted_finding_count,
                   inserted_finding_count, warning_count, warnings, created_by, created_at
            FROM scan_external_evidence_sources
            WHERE scan_id = $1
            ORDER BY created_at DESC;
            "#,
        )
        .bind(scan_id)
        .fetch_all(&self.pool)
        .await?;

        let external_evidence_sources = source_rows
            .into_iter()
            .map(|row| {
                let warnings_value: Value = row.try_get("warnings")?;
                Ok(ExternalEvidenceSource {
                    id: row.try_get::<Uuid, _>("id")?.to_string(),
                    tool_id: row.try_get("tool_id")?,
                    tool_name: row.try_get("tool_name")?,
                    file_name: row.try_get("file_name")?,
                    submitted_finding_count: row.try_get("submitted_finding_count")?,
                    inserted_finding_count: row.try_get("inserted_finding_count")?,
                    warning_count: row.try_get("warning_count")?,
                    warnings: serde_json::from_value(warnings_value).unwrap_or_default(),
                    created_by: row.try_get("created_by")?,
                    created_at: format_timestamp(row.try_get("created_at")?),
                })
            })
            .collect::<Result<Vec<_>, sqlx::Error>>()?;

        let progress_rows = sqlx::query(
            r#"
            SELECT id, phase, percent, pages_seen, estimated_total_pages, message, created_at
            FROM scan_progress_events
            WHERE scan_id = $1
            ORDER BY created_at DESC
            LIMIT 200;
            "#,
        )
        .bind(scan_id)
        .fetch_all(&self.pool)
        .await?;

        let mut progress_log = progress_rows
            .into_iter()
            .map(|row| {
                Ok(ScanProgressLog {
                    id: row.try_get::<Uuid, _>("id")?.to_string(),
                    phase: row.try_get("phase")?,
                    percent: row.try_get("percent")?,
                    pages_seen: row.try_get("pages_seen")?,
                    estimated_total_pages: row.try_get("estimated_total_pages")?,
                    message: row.try_get("message")?,
                    created_at: format_timestamp(row.try_get("created_at")?),
                })
            })
            .collect::<Result<Vec<_>, sqlx::Error>>()?;
        progress_log.reverse();

        Ok(Some(StoredScanReport {
            id: row.try_get::<Uuid, _>("id")?.to_string(),
            target_url: row.try_get("target_url")?,
            engagement_id: row
                .try_get::<Option<Uuid>, _>("engagement_id")?
                .map(|id| id.to_string()),
            customer_name: row.try_get("customer_name")?,
            engagement_name: row.try_get("engagement_name")?,
            authorized_by: row.try_get("authorized_by")?,
            scope_hosts: {
                let value: Value = row.try_get("scope_hosts")?;
                serde_json::from_value(value).unwrap_or_default()
            },
            authorized: row.try_get("authorized")?,
            status: row.try_get("status")?,
            scan_engine: row.try_get("scan_engine")?,
            options: ScanOptions {
                max_pages: row.try_get::<i32, _>("max_pages")? as usize,
                active_checks: row.try_get("active_checks")?,
                engine: row.try_get("scan_engine")?,
                custom_headers: Default::default(),
                login: None,
                secondary_login: None,
            },
            pages,
            findings,
            external_evidence_sources,
            progress_percent: row.try_get("progress_percent")?,
            progress_phase: row.try_get("progress_phase")?,
            pages_seen: row.try_get("pages_seen")?,
            estimated_total_pages: row.try_get("estimated_total_pages")?,
            progress_message: row.try_get("progress_message")?,
            last_progress_at: format_optional(row.try_get("last_progress_at")?),
            error_message: row.try_get("error_message")?,
            progress_log,
            started_at: format_optional(row.try_get("started_at")?),
            finished_at: format_optional(row.try_get("finished_at")?),
            queued_at: format_optional(row.try_get("queued_at")?),
            created_at: format_timestamp(row.try_get("created_at")?),
            updated_at: format_timestamp(row.try_get("updated_at")?),
        }))
    }
}

#[derive(Default)]
struct SeverityCounts {
    critical: i32,
    high: i32,
    medium: i32,
    low: i32,
}

impl SeverityCounts {
    fn from_findings(findings: &[ScanFinding]) -> Self {
        let mut counts = Self::default();
        for finding in findings {
            match finding.severity.to_lowercase().as_str() {
                "critical" => counts.critical += 1,
                "high" => counts.high += 1,
                "medium" => counts.medium += 1,
                "low" => counts.low += 1,
                _ => {}
            }
        }
        counts
    }
}

fn row_to_scan_run_summary(row: sqlx::postgres::PgRow) -> Result<ScanRunSummary> {
    Ok(ScanRunSummary {
        id: row.try_get::<Uuid, _>("id")?.to_string(),
        target_url: row.try_get("target_url")?,
        created_by: row.try_get("created_by")?,
        engagement_id: row
            .try_get::<Option<Uuid>, _>("engagement_id")?
            .map(|id| id.to_string()),
        customer_name: row.try_get("customer_name")?,
        engagement_name: row.try_get("engagement_name")?,
        authorized_by: row.try_get("authorized_by")?,
        status: row.try_get("status")?,
        scan_engine: row.try_get("scan_engine")?,
        active_checks: row.try_get("active_checks")?,
        max_pages: row.try_get("max_pages")?,
        progress_percent: row.try_get("progress_percent")?,
        progress_phase: row.try_get("progress_phase")?,
        pages_seen: row.try_get("pages_seen")?,
        estimated_total_pages: row.try_get("estimated_total_pages")?,
        progress_message: row.try_get("progress_message")?,
        last_progress_at: format_optional(row.try_get("last_progress_at")?),
        finding_count: row.try_get("finding_count")?,
        critical_count: row.try_get("critical_count")?,
        high_count: row.try_get("high_count")?,
        medium_count: row.try_get("medium_count")?,
        low_count: row.try_get("low_count")?,
        error_message: row.try_get("error_message")?,
        started_at: format_optional(row.try_get("started_at")?),
        finished_at: format_optional(row.try_get("finished_at")?),
        queued_at: format_optional(row.try_get("queued_at")?),
        created_at: format_timestamp(row.try_get("created_at")?),
        updated_at: format_timestamp(row.try_get("updated_at")?),
    })
}

fn row_to_engagement_summary(row: sqlx::postgres::PgRow) -> Result<EngagementSummary> {
    let scope_value: Value = row.try_get("scope_hosts")?;
    Ok(EngagementSummary {
        id: row.try_get::<Uuid, _>("id")?.to_string(),
        customer_name: row.try_get("customer_name")?,
        engagement_name: row.try_get("engagement_name")?,
        authorized_by: row.try_get("authorized_by")?,
        scope_hosts: serde_json::from_value(scope_value).unwrap_or_default(),
        status: row.try_get("status")?,
        notes: row.try_get("notes")?,
        created_at: format_timestamp(row.try_get("created_at")?),
        updated_at: format_timestamp(row.try_get("updated_at")?),
        scan_count: row.try_get("scan_count")?,
        total_findings: row.try_get("total_findings")?,
    })
}

/// Same "identical bug" definition used to dedupe findings within a single
/// scan (scanner::finding_dedupe_key): same rule, same URL, same
/// parameter-or-location.
fn aggregated_finding_key(
    finding_id: &str,
    url: &str,
    parameter: Option<&str>,
    location: &str,
) -> String {
    let loc = parameter
        .map(str::trim)
        .filter(|value| !value.is_empty())
        .unwrap_or(location)
        .trim()
        .to_lowercase();
    format!(
        "{}|{}|{}",
        finding_id.to_lowercase(),
        url.trim().to_lowercase(),
        loc
    )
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

fn parse_rfc3339(value: &str) -> Result<DateTime<Utc>> {
    Ok(DateTime::parse_from_rfc3339(value)
        .with_context(|| format!("invalid timestamp: {value}"))?
        .with_timezone(&Utc))
}

fn format_optional(value: Option<DateTime<Utc>>) -> Option<String> {
    value.map(format_timestamp)
}

fn format_timestamp(value: DateTime<Utc>) -> String {
    value.to_rfc3339()
}

fn sanitize_pages(pages: &[ScannedPage]) -> Vec<ScannedPage> {
    pages
        .iter()
        .map(|page| ScannedPage {
            url: sanitize_text(&page.url),
            status: page.status,
            title: sanitize_text(&page.title),
            links: page.links,
            forms: page.forms,
        })
        .collect()
}

fn sanitize_findings(findings: &[ScanFinding]) -> Vec<ScanFinding> {
    findings
        .iter()
        .map(|finding| ScanFinding {
            oob_token: None,
            id: sanitize_text(&finding.id),
            title: sanitize_text(&finding.title),
            severity: sanitize_text(&finding.severity),
            confidence: sanitize_text(&finding.confidence),
            url: sanitize_text(&finding.url),
            parameter: sanitize_optional_string(finding.parameter.as_ref()),
            location: sanitize_text(&finding.location),
            evidence: sanitize_text(&finding.evidence),
            remediation: sanitize_text(&finding.remediation),
            references: sanitize_string_slice(&finding.references),
            evidence_request: sanitize_optional_string(finding.evidence_request.as_ref()),
            evidence_response: sanitize_optional_string(finding.evidence_response.as_ref()),
        })
        .collect()
}

fn sanitize_json_value(value: Value) -> Value {
    match value {
        Value::String(value) => Value::String(sanitize_text(&value)),
        Value::Array(values) => Value::Array(values.into_iter().map(sanitize_json_value).collect()),
        Value::Object(values) => Value::Object(
            values
                .into_iter()
                .map(|(key, value)| (sanitize_text(&key), sanitize_json_value(value)))
                .collect(),
        ),
        other => other,
    }
}

fn sanitize_string_slice(values: &[String]) -> Vec<String> {
    values.iter().map(|value| sanitize_text(value)).collect()
}

fn normalize_job_scope_hosts(target_url: &str, values: Vec<String>) -> Vec<String> {
    let mut hosts = values
        .into_iter()
        .map(|value| sanitize_text(value.trim()).to_lowercase())
        .filter(|value| !value.is_empty())
        .collect::<Vec<_>>();
    if hosts.is_empty() {
        if let Some(host) = target_host(target_url) {
            hosts.push(host);
        }
    }
    hosts.sort();
    hosts.dedup();
    hosts
}

fn default_job_customer_name(target_url: &str, scope_hosts: &[String]) -> String {
    scope_hosts
        .first()
        .cloned()
        .or_else(|| target_host(target_url))
        .unwrap_or_else(|| sanitize_text(target_url))
}

fn default_job_engagement_name() -> String {
    "Web assessment".to_string()
}

fn engagement_cache_key(
    customer_name: &str,
    engagement_name: &str,
    scope_hosts: &[String],
) -> String {
    format!(
        "{}|{}|{}",
        customer_name.to_lowercase(),
        engagement_name.to_lowercase(),
        scope_hosts.join(",")
    )
}

fn target_host(target_url: &str) -> Option<String> {
    Url::parse(target_url)
        .ok()
        .and_then(|url| url.host_str().map(|host| host.to_lowercase()))
}

fn clean_optional_owned(value: Option<String>) -> Option<String> {
    value
        .map(|value| sanitize_text(value.trim()))
        .filter(|value| !value.is_empty())
}

fn sanitize_optional_str(value: Option<&str>) -> Option<String> {
    value.map(sanitize_text)
}

fn sanitize_optional_string(value: Option<&String>) -> Option<String> {
    value.map(|value| sanitize_text(value))
}

fn sanitize_text(value: &str) -> String {
    if value.contains('\0') {
        value.replace('\0', "")
    } else {
        value.to_string()
    }
}

fn truncate(value: &str, max_chars: usize) -> String {
    let value = sanitize_text(value);
    if value.chars().count() <= max_chars {
        return value;
    }
    let mut output = value.chars().take(max_chars).collect::<String>();
    output.push_str("...");
    output
}

fn normalize_workflow_status(value: &str) -> Result<String> {
    let normalized = value.trim().to_lowercase();
    match normalized.as_str() {
        "new" | "confirmed" | "false_positive" | "accepted_risk" | "fixing" | "fixed"
        | "retest_passed" | "retest_failed" => Ok(normalized),
        _ => anyhow::bail!("invalid finding workflow status: {value}"),
    }
}
