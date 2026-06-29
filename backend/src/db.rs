use anyhow::{Context, Result};
use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use serde_json::Value;
use sqlx::{postgres::PgPoolOptions, PgPool, Row};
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
    pub started_at: Option<String>,
    pub finished_at: Option<String>,
    pub queued_at: Option<String>,
    pub created_at: String,
    pub updated_at: String,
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
            "ALTER TABLE scan_runs ADD COLUMN IF NOT EXISTS custom_headers JSONB NOT NULL DEFAULT '{}'::jsonb;",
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

        Ok(())
    }

    pub async fn create_scan_run(&self, draft: ScanRunDraft<'_>) -> Result<Uuid> {
        let id = Uuid::new_v4();
        let headers_json = serde_json::to_value(&draft.options.custom_headers)
            .unwrap_or(serde_json::Value::Object(Default::default()));
        let scope_hosts_json = serde_json::to_value(draft.scope_hosts)?;
        sqlx::query(
            r#"
            INSERT INTO scan_runs (
                id, target_url, created_by, engagement_id, customer_name, engagement_name,
                authorized_by, scope_hosts, status, scan_engine, active_checks, max_pages,
                authorized, custom_headers, progress_percent, progress_phase, pages_seen,
                estimated_total_pages, progress_message, last_progress_at, finding_count,
                critical_count, high_count, medium_count, low_count, pages, queued_at,
                created_at, updated_at
            )
            VALUES (
                $1, $2, $3, $4, $5, $6, $7, $8, 'queued', $9, $10, $11, $12, $13,
                0, 'queued', 0, $11, 'Queued for worker', now(), 0, 0, 0, 0, 0,
                '[]'::jsonb, now(), now(), now()
            );
            "#,
        )
        .bind(id)
        .bind(draft.target_url)
        .bind(draft.created_by)
        .bind(draft.engagement_id)
        .bind(draft.customer_name)
        .bind(draft.engagement_name)
        .bind(draft.authorized_by)
        .bind(scope_hosts_json)
        .bind(draft.scan_engine)
        .bind(draft.options.active_checks)
        .bind(draft.options.max_pages as i32)
        .bind(draft.authorized)
        .bind(headers_json)
        .execute(&self.pool)
        .await?;
        Ok(id)
    }

    pub async fn create_engagement(&self, draft: EngagementDraft) -> Result<Uuid> {
        let id = Uuid::new_v4();
        let scope_hosts_json = serde_json::to_value(&draft.scope_hosts)?;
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
        .bind(draft.customer_name)
        .bind(draft.engagement_name)
        .bind(draft.authorized_by)
        .bind(scope_hosts_json)
        .bind(draft.notes)
        .bind(draft.created_by)
        .execute(&self.pool)
        .await?;
        Ok(id)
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
        .bind(actor)
        .bind(action)
        .bind(details)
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
                COUNT(*) FILTER (WHERE status = 'failed') AS failed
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
            WHERE id = $1;
            "#,
        )
        .bind(scan_id)
        .execute(&self.pool)
        .await?;
        Ok(())
    }

    pub async fn claim_next_job(&self) -> Result<Option<ScanJobRecord>> {
        let Some(row) = sqlx::query(
            r#"
            WITH next_job AS (
                SELECT id
                FROM scan_runs
                WHERE status = 'queued'
                ORDER BY created_at ASC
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
                      scan_runs.custom_headers, scan_runs.scan_engine, scan_runs.engagement_id;
            "#,
        )
        .fetch_optional(&self.pool)
        .await?
        else {
            return Ok(None);
        };

        let custom_headers: std::collections::HashMap<String, String> = row
            .try_get::<sqlx::types::Json<std::collections::HashMap<String, String>>, _>(
                "custom_headers",
            )
            .map(|j| j.0)
            .unwrap_or_default();

        Ok(Some(ScanJobRecord {
            id: row.try_get("id")?,
            target_url: row.try_get("target_url")?,
            status: row.try_get("status")?,
            authorized: row.try_get("authorized")?,
            engagement_id: row.try_get("engagement_id")?,
            options: ScanOptions {
                active_checks: row.try_get("active_checks")?,
                max_pages: row.try_get::<i32, _>("max_pages")? as usize,
                engine: row.try_get("scan_engine")?,
                custom_headers,
            },
        }))
    }

    pub async fn requeue_stale_running_jobs(&self, stale_secs: i64) -> Result<u64> {
        let result = sqlx::query(
            r#"
            UPDATE scan_runs
            SET status = 'queued',
                started_at = NULL,
                updated_at = now(),
                error_message = 'Requeued after worker interruption'
            WHERE status = 'running'
              AND started_at IS NOT NULL
              AND started_at < now() - ($1 * INTERVAL '1 second');
            "#,
        )
        .bind(stale_secs)
        .execute(&self.pool)
        .await?;
        Ok(result.rows_affected())
    }

    pub async fn mark_failed(&self, scan_id: Uuid, error: &str) -> Result<()> {
        sqlx::query(
            r#"
            UPDATE scan_runs
            SET status = 'failed',
                error_message = $2,
                progress_phase = 'failed',
                progress_message = $2,
                last_progress_at = now(),
                finished_at = now(),
                updated_at = now()
            WHERE id = $1;
            "#,
        )
        .bind(scan_id)
        .bind(truncate(error, 2000))
        .execute(&self.pool)
        .await?;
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
        sqlx::query(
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
        .bind(phase)
        .bind(pages_seen)
        .bind(estimated_total_pages)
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
        let started_at = parse_rfc3339(&report.started_at)?;
        let finished_at = parse_rfc3339(&report.finished_at)?;
        let counts = SeverityCounts::from_findings(&report.findings);
        let pages_json = serde_json::to_value(&report.pages)?;

        let mut tx = self.pool.begin().await?;
        sqlx::query(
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
            WHERE id = $1;
            "#,
        )
        .bind(scan_id)
        .bind(&report.target)
        .bind(report.options.active_checks)
        .bind(report.options.max_pages as i32)
        .bind(report.findings.len() as i32)
        .bind(counts.critical)
        .bind(counts.high)
        .bind(counts.medium)
        .bind(counts.low)
        .bind(pages_json)
        .bind(started_at)
        .bind(finished_at)
        .bind(&report.options.engine)
        .bind(report.pages.len() as i32)
        .execute(&mut *tx)
        .await?;

        sqlx::query("DELETE FROM scan_pages WHERE scan_id = $1")
            .bind(scan_id)
            .execute(&mut *tx)
            .await?;
        sqlx::query("DELETE FROM scan_findings WHERE scan_id = $1")
            .bind(scan_id)
            .execute(&mut *tx)
            .await?;

        for page in &report.pages {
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

        for finding in &report.findings {
            sqlx::query(
                r#"
                INSERT INTO scan_findings (
                    id, scan_id, finding_id, title, severity, confidence, url,
                    parameter, location, evidence, remediation, reference_urls
                )
                VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12);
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
            .execute(&mut *tx)
            .await?;
        }

        tx.commit().await?;
        Ok(())
    }

    pub async fn load_job(&self, scan_id: Uuid) -> Result<Option<ScanJobRecord>> {
        let Some(row) = sqlx::query(
            r#"
            SELECT id, target_url, status, active_checks, max_pages, authorized,
                   custom_headers, scan_engine, engagement_id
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

        let custom_headers: std::collections::HashMap<String, String> = row
            .try_get::<sqlx::types::Json<std::collections::HashMap<String, String>>, _>(
                "custom_headers",
            )
            .map(|j| j.0)
            .unwrap_or_default();

        Ok(Some(ScanJobRecord {
            id: row.try_get("id")?,
            target_url: row.try_get("target_url")?,
            status: row.try_get("status")?,
            authorized: row.try_get("authorized")?,
            engagement_id: row.try_get("engagement_id")?,
            options: ScanOptions {
                active_checks: row.try_get("active_checks")?,
                max_pages: row.try_get::<i32, _>("max_pages")? as usize,
                engine: row.try_get("scan_engine")?,
                custom_headers,
            },
        }))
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

        rows.into_iter()
            .map(|row| {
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
            })
            .collect()
    }

    pub async fn list_engagements(&self, limit: i64) -> Result<Vec<EngagementSummary>> {
        let rows = sqlx::query(
            r#"
            SELECT id, customer_name, engagement_name, authorized_by, scope_hosts,
                   status, notes, created_at, updated_at
            FROM engagements
            ORDER BY created_at DESC
            LIMIT $1;
            "#,
        )
        .bind(limit)
        .fetch_all(&self.pool)
        .await?;

        rows.into_iter()
            .map(|row| {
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
                })
            })
            .collect()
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
                      assignee, remediation_notes, fixed_at, retest_status;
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
                   assignee, remediation_notes, fixed_at, retest_status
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
                })
            })
            .collect::<Result<Vec<_>, sqlx::Error>>()?;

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

fn truncate(value: &str, max_chars: usize) -> String {
    if value.chars().count() <= max_chars {
        return value.to_string();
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
