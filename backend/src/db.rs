use std::collections::HashMap;

use anyhow::{Context, Result};
use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use serde_json::Value;
use sqlx::{postgres::PgPoolOptions, PgPool, Row};
use url::Url;
use uuid::Uuid;

use crate::scanner::{ScanFinding, ScanOptions, ScanReport, ScannedPage};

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

#[derive(Clone, Debug, Deserialize, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct StoredScanReport {
    pub id: String,
    pub target_url: String,
    pub engagement_id: Option<String>,
    pub customer_name: Option<String>,
    pub engagement_name: Option<String>,
    pub authorized_by: Option<String>,
    pub status: String,
    pub scan_engine: String,
    pub options: ScanOptions,
    pub pages: Vec<ScannedPage>,
    pub findings: Vec<StoredScanFinding>,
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

    pub async fn migrate(&self) -> Result<()> {
        sqlx::query(
            r#"
            CREATE TABLE IF NOT EXISTS engagements (
                id UUID PRIMARY KEY,
                customer_name TEXT NOT NULL,
                engagement_name TEXT NOT NULL,
                authorized_by TEXT,
                scope_hosts JSONB NOT NULL DEFAULT '[]'::jsonb,
                status TEXT NOT NULL DEFAULT 'active',
                notes TEXT,
                created_by TEXT,
                created_at TIMESTAMPTZ NOT NULL DEFAULT now(),
                updated_at TIMESTAMPTZ NOT NULL DEFAULT now()
            );
            "#,
        )
        .execute(&self.pool)
        .await?;

        sqlx::query(
            r#"
            CREATE TABLE IF NOT EXISTS scan_runs (
                id UUID PRIMARY KEY,
                target_url TEXT NOT NULL,
                created_by TEXT,
                engagement_id UUID REFERENCES engagements(id) ON DELETE SET NULL,
                customer_name TEXT,
                engagement_name TEXT,
                authorized_by TEXT,
                scope_hosts JSONB NOT NULL DEFAULT '[]'::jsonb,
                status TEXT NOT NULL DEFAULT 'queued',
                scan_engine TEXT NOT NULL DEFAULT 'rulescan',
                active_checks BOOLEAN NOT NULL DEFAULT FALSE,
                max_pages INTEGER NOT NULL DEFAULT 20,
                authorized BOOLEAN NOT NULL DEFAULT FALSE,
                progress_percent INTEGER NOT NULL DEFAULT 0,
                progress_phase TEXT NOT NULL DEFAULT 'queued',
                pages_seen INTEGER NOT NULL DEFAULT 0,
                estimated_total_pages INTEGER NOT NULL DEFAULT 0,
                progress_message TEXT,
                last_progress_at TIMESTAMPTZ,
                finding_count INTEGER NOT NULL DEFAULT 0,
                critical_count INTEGER NOT NULL DEFAULT 0,
                high_count INTEGER NOT NULL DEFAULT 0,
                medium_count INTEGER NOT NULL DEFAULT 0,
                low_count INTEGER NOT NULL DEFAULT 0,
                error_message TEXT,
                pages JSONB NOT NULL DEFAULT '[]'::jsonb,
                queued_at TIMESTAMPTZ,
                started_at TIMESTAMPTZ,
                finished_at TIMESTAMPTZ,
                created_at TIMESTAMPTZ NOT NULL DEFAULT now(),
                updated_at TIMESTAMPTZ NOT NULL DEFAULT now()
            );
            "#,
        )
        .execute(&self.pool)
        .await?;

        sqlx::query(
            r#"
            CREATE TABLE IF NOT EXISTS audit_events (
                id UUID PRIMARY KEY,
                scan_id UUID REFERENCES scan_runs(id) ON DELETE SET NULL,
                actor TEXT,
                action TEXT NOT NULL,
                details JSONB NOT NULL DEFAULT '{}'::jsonb,
                created_at TIMESTAMPTZ NOT NULL DEFAULT now()
            );
            "#,
        )
        .execute(&self.pool)
        .await?;

        sqlx::query(
            r#"
            CREATE TABLE IF NOT EXISTS scan_progress_events (
                id UUID PRIMARY KEY,
                scan_id UUID NOT NULL REFERENCES scan_runs(id) ON DELETE CASCADE,
                phase TEXT NOT NULL,
                percent INTEGER NOT NULL DEFAULT 0,
                pages_seen INTEGER NOT NULL DEFAULT 0,
                estimated_total_pages INTEGER NOT NULL DEFAULT 0,
                message TEXT NOT NULL,
                created_at TIMESTAMPTZ NOT NULL DEFAULT now()
            );
            "#,
        )
        .execute(&self.pool)
        .await?;

        sqlx::query(
            r#"
            CREATE TABLE IF NOT EXISTS scan_pages (
                id UUID PRIMARY KEY,
                scan_id UUID NOT NULL REFERENCES scan_runs(id) ON DELETE CASCADE,
                url TEXT NOT NULL,
                status INTEGER NOT NULL,
                title TEXT NOT NULL,
                links INTEGER NOT NULL DEFAULT 0,
                forms INTEGER NOT NULL DEFAULT 0,
                created_at TIMESTAMPTZ NOT NULL DEFAULT now()
            );
            "#,
        )
        .execute(&self.pool)
        .await?;

        sqlx::query(
            r#"
            CREATE TABLE IF NOT EXISTS scan_findings (
                id UUID PRIMARY KEY,
                scan_id UUID NOT NULL REFERENCES scan_runs(id) ON DELETE CASCADE,
                finding_id TEXT NOT NULL,
                title TEXT NOT NULL,
                severity TEXT NOT NULL,
                confidence TEXT NOT NULL,
                url TEXT NOT NULL,
                parameter TEXT,
                location TEXT NOT NULL,
                evidence TEXT NOT NULL,
                remediation TEXT NOT NULL,
                reference_urls JSONB NOT NULL DEFAULT '[]'::jsonb,
                workflow_status TEXT NOT NULL DEFAULT 'new',
                assignee TEXT,
                remediation_notes TEXT,
                fixed_at TIMESTAMPTZ,
                retest_status TEXT,
                created_at TIMESTAMPTZ NOT NULL DEFAULT now()
            );
            "#,
        )
        .execute(&self.pool)
        .await?;

        for statement in [
            "ALTER TABLE scan_runs ADD COLUMN IF NOT EXISTS active_checks BOOLEAN NOT NULL DEFAULT FALSE;",
            "ALTER TABLE scan_runs ADD COLUMN IF NOT EXISTS created_by TEXT;",
            "ALTER TABLE scan_runs ADD COLUMN IF NOT EXISTS engagement_id UUID REFERENCES engagements(id) ON DELETE SET NULL;",
            "ALTER TABLE scan_runs ADD COLUMN IF NOT EXISTS customer_name TEXT;",
            "ALTER TABLE scan_runs ADD COLUMN IF NOT EXISTS engagement_name TEXT;",
            "ALTER TABLE scan_runs ADD COLUMN IF NOT EXISTS authorized_by TEXT;",
            "ALTER TABLE scan_runs ADD COLUMN IF NOT EXISTS scope_hosts JSONB NOT NULL DEFAULT '[]'::jsonb;",
            "ALTER TABLE scan_runs ADD COLUMN IF NOT EXISTS scan_engine TEXT NOT NULL DEFAULT 'rulescan';",
            "ALTER TABLE scan_runs ADD COLUMN IF NOT EXISTS max_pages INTEGER NOT NULL DEFAULT 20;",
            "ALTER TABLE scan_runs ADD COLUMN IF NOT EXISTS authorized BOOLEAN NOT NULL DEFAULT FALSE;",
            "ALTER TABLE scan_runs ADD COLUMN IF NOT EXISTS progress_percent INTEGER NOT NULL DEFAULT 0;",
            "ALTER TABLE scan_runs ADD COLUMN IF NOT EXISTS progress_phase TEXT NOT NULL DEFAULT 'queued';",
            "ALTER TABLE scan_runs ADD COLUMN IF NOT EXISTS pages_seen INTEGER NOT NULL DEFAULT 0;",
            "ALTER TABLE scan_runs ADD COLUMN IF NOT EXISTS estimated_total_pages INTEGER NOT NULL DEFAULT 0;",
            "ALTER TABLE scan_runs ADD COLUMN IF NOT EXISTS progress_message TEXT;",
            "ALTER TABLE scan_runs ADD COLUMN IF NOT EXISTS last_progress_at TIMESTAMPTZ;",
            "ALTER TABLE scan_runs ADD COLUMN IF NOT EXISTS finding_count INTEGER NOT NULL DEFAULT 0;",
            "ALTER TABLE scan_runs ADD COLUMN IF NOT EXISTS critical_count INTEGER NOT NULL DEFAULT 0;",
            "ALTER TABLE scan_runs ADD COLUMN IF NOT EXISTS high_count INTEGER NOT NULL DEFAULT 0;",
            "ALTER TABLE scan_runs ADD COLUMN IF NOT EXISTS medium_count INTEGER NOT NULL DEFAULT 0;",
            "ALTER TABLE scan_runs ADD COLUMN IF NOT EXISTS low_count INTEGER NOT NULL DEFAULT 0;",
            "ALTER TABLE scan_runs ADD COLUMN IF NOT EXISTS error_message TEXT;",
            "ALTER TABLE scan_runs ADD COLUMN IF NOT EXISTS pages JSONB NOT NULL DEFAULT '[]'::jsonb;",
            "ALTER TABLE scan_runs ADD COLUMN IF NOT EXISTS queued_at TIMESTAMPTZ;",
            "ALTER TABLE scan_runs ADD COLUMN IF NOT EXISTS started_at TIMESTAMPTZ;",
            "ALTER TABLE scan_runs ADD COLUMN IF NOT EXISTS finished_at TIMESTAMPTZ;",
            "ALTER TABLE scan_runs ADD COLUMN IF NOT EXISTS updated_at TIMESTAMPTZ NOT NULL DEFAULT now();",
            "ALTER TABLE scan_findings ADD COLUMN IF NOT EXISTS reference_urls JSONB NOT NULL DEFAULT '[]'::jsonb;",
            "ALTER TABLE scan_findings ADD COLUMN IF NOT EXISTS workflow_status TEXT NOT NULL DEFAULT 'new';",
            "ALTER TABLE scan_findings ADD COLUMN IF NOT EXISTS assignee TEXT;",
            "ALTER TABLE scan_findings ADD COLUMN IF NOT EXISTS remediation_notes TEXT;",
            "ALTER TABLE scan_findings ADD COLUMN IF NOT EXISTS fixed_at TIMESTAMPTZ;",
            "ALTER TABLE scan_findings ADD COLUMN IF NOT EXISTS retest_status TEXT;",
            "ALTER TABLE scan_findings ADD COLUMN IF NOT EXISTS evidence_request TEXT;",
            "ALTER TABLE scan_findings ADD COLUMN IF NOT EXISTS evidence_response TEXT;",
            "ALTER TABLE scan_runs ADD COLUMN IF NOT EXISTS custom_headers JSONB NOT NULL DEFAULT '{}'::jsonb;",
            "ALTER TABLE scan_runs ADD COLUMN IF NOT EXISTS login_config JSONB;",
            // AES-256-GCM ciphertext for custom_headers/login_config when
            // RULESCAN_CREDENTIAL_KEY is configured; see backend/src/crypto.rs
            // and migrations/002_credential_encryption.sql.
            "ALTER TABLE scan_runs ADD COLUMN IF NOT EXISTS custom_headers_enc TEXT;",
            "ALTER TABLE scan_runs ADD COLUMN IF NOT EXISTS login_config_enc TEXT;",
        ] {
            sqlx::query(statement).execute(&self.pool).await?;
        }

        sqlx::query("CREATE INDEX IF NOT EXISTS scan_runs_status_created_idx ON scan_runs(status, created_at);")
            .execute(&self.pool)
            .await?;
        sqlx::query(
            "CREATE INDEX IF NOT EXISTS scan_runs_created_at_idx ON scan_runs(created_at DESC);",
        )
        .execute(&self.pool)
        .await?;
        sqlx::query(
            "CREATE INDEX IF NOT EXISTS scan_runs_engagement_id_idx ON scan_runs(engagement_id);",
        )
        .execute(&self.pool)
        .await?;
        sqlx::query(
            "CREATE INDEX IF NOT EXISTS engagements_created_at_idx ON engagements(created_at DESC);",
        )
        .execute(&self.pool)
        .await?;
        sqlx::query("CREATE INDEX IF NOT EXISTS scan_pages_scan_id_idx ON scan_pages(scan_id);")
            .execute(&self.pool)
            .await?;
        sqlx::query(
            "CREATE INDEX IF NOT EXISTS scan_findings_scan_id_idx ON scan_findings(scan_id);",
        )
        .execute(&self.pool)
        .await?;
        sqlx::query(
            "CREATE INDEX IF NOT EXISTS audit_events_scan_id_idx ON audit_events(scan_id);",
        )
        .execute(&self.pool)
        .await?;
        sqlx::query(
            "CREATE INDEX IF NOT EXISTS scan_progress_events_scan_created_idx ON scan_progress_events(scan_id, created_at DESC);",
        )
        .execute(&self.pool)
        .await?;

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

        let scope_hosts_json = serde_json::to_value(sanitize_string_slice(draft.scope_hosts))?;
        sqlx::query(
            r#"
            INSERT INTO scan_runs (
                id, target_url, created_by, engagement_id, customer_name, engagement_name,
                authorized_by, scope_hosts, status, scan_engine, active_checks, max_pages,
                authorized, custom_headers, login_config, custom_headers_enc, login_config_enc,
                progress_percent, progress_phase, pages_seen,
                estimated_total_pages, progress_message, last_progress_at, finding_count,
                critical_count, high_count, medium_count, low_count, pages, queued_at,
                created_at, updated_at
            )
            VALUES (
                $1, $2, $3, $4, $5, $6, $7, $8, 'queued', $9, $10, $11, $12, $13, $14, $15, $16,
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

    pub async fn claim_next_job(
        &self,
        engines: &[String],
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
                updated_at = now()
            FROM next_job
            WHERE scan_runs.id = next_job.id
            RETURNING scan_runs.id, scan_runs.target_url, scan_runs.status,
                      scan_runs.active_checks, scan_runs.max_pages, scan_runs.authorized,
                      scan_runs.custom_headers, scan_runs.login_config,
                      scan_runs.custom_headers_enc, scan_runs.login_config_enc,
                      scan_runs.scan_engine, scan_runs.engagement_id;
            "#,
        )
        .bind(engines)
        .fetch_optional(&self.pool)
        .await?
        else {
            return Ok(None);
        };

        let job_id: Uuid = row.try_get("id")?;

        let decoded = (|| -> Result<(HashMap<String, String>, Option<crate::scanner::LoginConfig>)> {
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
                    .try_get::<Option<sqlx::types::Json<crate::scanner::LoginConfig>>, _>(
                        "login_config",
                    )
                    .ok()
                    .flatten()
                    .map(|j| j.0),
            };

            Ok((custom_headers, login))
        })();

        let (custom_headers, login) = match decoded {
            Ok(value) => value,
            Err(error) => {
                let message = format!("Worker error: {error:#}");
                tracing::error!(scan_id = %job_id, error = %error, "failed to decode scan job credentials");
                self.mark_failed(job_id, &message).await?;
                return Ok(None);
            }
        };

        Ok(Some(ScanJobRecord {
            id: job_id,
            target_url: row.try_get("target_url")?,
            status: row.try_get("status")?,
            authorized: row.try_get("authorized")?,
            engagement_id: row.try_get("engagement_id")?,
            options: ScanOptions {
                active_checks: row.try_get("active_checks")?,
                max_pages: row.try_get::<i32, _>("max_pages")? as usize,
                engine: row.try_get("scan_engine")?,
                custom_headers,
                login,
            },
        }))
    }

    pub async fn fail_stale_running_jobs(&self, stale_secs: i64, max_age_secs: i64) -> Result<u64> {
        let message = "Worker heartbeat expired before scan completed";
        let rows = sqlx::query(
            r#"
            UPDATE scan_runs
            SET status = 'failed',
                progress_phase = 'failed',
                progress_message = $3,
                error_message = $3,
                last_progress_at = now(),
                finished_at = now(),
                updated_at = now(),
                progress_percent = LEAST(GREATEST(progress_percent, 1), 99)
            WHERE status = 'running'
              AND (
                  COALESCE(last_progress_at, started_at, updated_at, created_at) < now() - ($1 * INTERVAL '1 second')
                  OR COALESCE(queued_at, created_at) < now() - ($2 * INTERVAL '1 second')
              )
            RETURNING id;
            "#,
        )
        .bind(stale_secs)
        .bind(max_age_secs)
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

    pub async fn mark_failed(&self, scan_id: Uuid, error: &str) -> Result<()> {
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
            WHERE id = $1 AND status != 'canceled';
            "#,
        )
        .bind(scan_id)
        .bind(&message)
        .execute(&self.pool)
        .await?;
        if result.rows_affected() > 0 {
            self.insert_progress_event(scan_id, "failed", 100, 0, 0, &message)
                .await?;
        }
        Ok(())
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

    pub async fn complete_scan(&self, report: &ScanReport) -> Result<()> {
        let scan_id = report
            .scan_id
            .as_deref()
            .and_then(|id| Uuid::parse_str(id).ok())
            .context("completed report is missing a valid scan_id")?;
        if self.is_scan_canceled(scan_id).await? {
            return Ok(());
        }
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
            WHERE id = $1 AND status != 'canceled';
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
        .execute(&mut *tx)
        .await?;

        if update_result.rows_affected() == 0 {
            tx.rollback().await?;
            return Ok(());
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
        Ok(())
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
                        },
                    );
                }
            }
        }

        let mut findings: Vec<AggregatedFinding> = order
            .into_iter()
            .filter_map(|key| by_key.remove(&key))
            .collect();
        findings.sort_by(|a, b| {
            severity_rank(&b.severity)
                .cmp(&severity_rank(&a.severity))
                .then_with(|| b.occurrence_count.cmp(&a.occurrence_count))
                .then_with(|| a.title.cmp(&b.title))
        });
        Ok(findings)
    }

    pub async fn list_engagements(&self, limit: i64) -> Result<Vec<EngagementSummary>> {
        self.materialize_orphan_scan_runs().await?;

        let rows = sqlx::query(
            r#"
            SELECT e.id, e.customer_name, e.engagement_name, e.authorized_by, e.scope_hosts,
                   e.status, e.notes, e.created_at, e.updated_at,
                   COUNT(sr.id) AS scan_count,
                   COALESCE(SUM(sr.finding_count), 0) AS total_findings
            FROM engagements e
            LEFT JOIN scan_runs sr ON sr.engagement_id = e.id
            GROUP BY e.id
            ORDER BY e.created_at DESC
            LIMIT $1;
            "#,
        )
        .bind(limit)
        .fetch_all(&self.pool)
        .await?;

        rows.into_iter().map(row_to_engagement_summary).collect()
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
                   authorized_by, status, scan_engine, active_checks, max_pages,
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
            status: row.try_get("status")?,
            scan_engine: row.try_get("scan_engine")?,
            options: ScanOptions {
                max_pages: row.try_get::<i32, _>("max_pages")? as usize,
                active_checks: row.try_get("active_checks")?,
                engine: row.try_get("scan_engine")?,
                custom_headers: Default::default(),
                login: None,
            },
            pages,
            findings,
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
