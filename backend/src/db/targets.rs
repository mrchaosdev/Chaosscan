use anyhow::Result;
use serde::Serialize;
use sqlx::Row;
use uuid::Uuid;

use super::{format_optional, format_timestamp, sanitize_text, Database};

#[derive(Clone, Debug, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct TargetSummary {
    pub id: String,
    pub engagement_id: String,
    pub customer_name: String,
    pub engagement_name: String,
    pub name: String,
    pub base_url: String,
    pub scope_hosts: Vec<String>,
    pub engine: String,
    pub max_pages: i32,
    pub active_checks: bool,
    pub credential_profile_id: Option<String>,
    pub credential_profile_name: Option<String>,
    pub notes: Option<String>,
    pub scan_count: i64,
    pub last_scan: Option<TargetLastScan>,
    pub created_by: Option<String>,
    pub created_at: String,
    pub updated_at: String,
}

#[derive(Clone, Debug, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct TargetLastScan {
    pub id: String,
    pub status: String,
    pub created_at: String,
    pub finished_at: Option<String>,
    pub finding_count: i32,
    pub critical_count: i32,
    pub high_count: i32,
}

#[derive(Clone, Debug)]
pub struct TargetDraft {
    pub engagement_id: Uuid,
    pub name: String,
    pub base_url: String,
    pub scope_hosts: Vec<String>,
    pub engine: String,
    pub max_pages: i32,
    pub active_checks: bool,
    pub credential_profile_id: Option<Uuid>,
    pub notes: Option<String>,
    pub created_by: Option<String>,
}

const TARGET_SELECT: &str = r#"
    SELECT t.id, t.engagement_id, e.customer_name, e.engagement_name, t.name, t.base_url,
           t.scope_hosts, t.engine, t.max_pages, t.active_checks, t.credential_profile_id,
           cp.name AS credential_profile_name, t.notes, t.created_by, t.created_at, t.updated_at,
           (SELECT COUNT(*) FROM scan_runs sr WHERE sr.target_id = t.id) AS scan_count,
           ls.id AS last_scan_id, ls.status AS last_scan_status,
           ls.created_at AS last_scan_created_at, ls.finished_at AS last_scan_finished_at,
           ls.finding_count AS last_scan_finding_count,
           ls.critical_count AS last_scan_critical_count,
           ls.high_count AS last_scan_high_count
    FROM targets t
    JOIN engagements e ON e.id = t.engagement_id
    LEFT JOIN credential_profiles cp ON cp.id = t.credential_profile_id
    LEFT JOIN LATERAL (
        SELECT sr.id, sr.status, sr.created_at, sr.finished_at, sr.finding_count,
               sr.critical_count, sr.high_count
        FROM scan_runs sr
        WHERE sr.target_id = t.id
        ORDER BY sr.created_at DESC
        LIMIT 1
    ) ls ON TRUE
"#;

impl Database {
    pub async fn create_target(&self, draft: TargetDraft) -> Result<Uuid> {
        let id = Uuid::new_v4();
        sqlx::query(
            r#"
            INSERT INTO targets (
                id, engagement_id, name, base_url, scope_hosts, engine, max_pages,
                active_checks, credential_profile_id, notes, created_by, created_at, updated_at
            )
            VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, now(), now());
            "#,
        )
        .bind(id)
        .bind(draft.engagement_id)
        .bind(sanitize_text(&draft.name))
        .bind(sanitize_text(&draft.base_url))
        .bind(serde_json::to_value(&draft.scope_hosts)?)
        .bind(sanitize_text(&draft.engine))
        .bind(draft.max_pages)
        .bind(draft.active_checks)
        .bind(draft.credential_profile_id)
        .bind(draft.notes.as_deref().map(sanitize_text))
        .bind(draft.created_by.as_deref().map(sanitize_text))
        .execute(&self.pool)
        .await?;
        Ok(id)
    }

    pub async fn update_target(&self, id: Uuid, draft: TargetDraft) -> Result<bool> {
        let result = sqlx::query(
            r#"
            UPDATE targets
            SET engagement_id = $2, name = $3, base_url = $4, scope_hosts = $5, engine = $6,
                max_pages = $7, active_checks = $8, credential_profile_id = $9, notes = $10,
                updated_at = now()
            WHERE id = $1;
            "#,
        )
        .bind(id)
        .bind(draft.engagement_id)
        .bind(sanitize_text(&draft.name))
        .bind(sanitize_text(&draft.base_url))
        .bind(serde_json::to_value(&draft.scope_hosts)?)
        .bind(sanitize_text(&draft.engine))
        .bind(draft.max_pages)
        .bind(draft.active_checks)
        .bind(draft.credential_profile_id)
        .bind(draft.notes.as_deref().map(sanitize_text))
        .execute(&self.pool)
        .await?;
        Ok(result.rows_affected() > 0)
    }

    pub async fn delete_target(&self, id: Uuid) -> Result<bool> {
        let result = sqlx::query("DELETE FROM targets WHERE id = $1;")
            .bind(id)
            .execute(&self.pool)
            .await?;
        Ok(result.rows_affected() > 0)
    }

    pub async fn get_target(&self, id: Uuid) -> Result<Option<TargetSummary>> {
        let row = sqlx::query(&format!("{TARGET_SELECT} WHERE t.id = $1;"))
            .bind(id)
            .fetch_optional(&self.pool)
            .await?;
        row.map(row_to_target_summary).transpose()
    }

    pub async fn list_targets(&self, engagement_id: Option<Uuid>) -> Result<Vec<TargetSummary>> {
        let rows = sqlx::query(&format!(
            "{TARGET_SELECT}
             WHERE ($1::uuid IS NULL OR t.engagement_id = $1)
             ORDER BY lower(e.customer_name), lower(t.name), t.created_at;"
        ))
        .bind(engagement_id)
        .fetch_all(&self.pool)
        .await?;
        rows.into_iter().map(row_to_target_summary).collect()
    }

    pub async fn find_target_by_url(
        &self,
        engagement_id: Uuid,
        base_url: &str,
        excluding: Option<Uuid>,
    ) -> Result<Option<Uuid>> {
        let id = sqlx::query_scalar::<_, Uuid>(
            r#"
            SELECT id FROM targets
            WHERE engagement_id = $1 AND lower(base_url) = lower($2)
              AND ($3::uuid IS NULL OR id <> $3)
            LIMIT 1;
            "#,
        )
        .bind(engagement_id)
        .bind(base_url)
        .bind(excluding)
        .fetch_optional(&self.pool)
        .await?;
        Ok(id)
    }

    pub async fn engagement_exists(&self, engagement_id: Uuid) -> Result<bool> {
        let exists =
            sqlx::query_scalar::<_, bool>("SELECT EXISTS (SELECT 1 FROM engagements WHERE id = $1);")
                .bind(engagement_id)
                .fetch_one(&self.pool)
                .await?;
        Ok(exists)
    }
}

fn row_to_target_summary(row: sqlx::postgres::PgRow) -> Result<TargetSummary> {
    let scope_hosts: serde_json::Value = row.try_get("scope_hosts")?;
    let last_scan = match row.try_get::<Option<Uuid>, _>("last_scan_id")? {
        Some(id) => Some(TargetLastScan {
            id: id.to_string(),
            status: row.try_get("last_scan_status")?,
            created_at: format_timestamp(row.try_get("last_scan_created_at")?),
            finished_at: format_optional(row.try_get("last_scan_finished_at")?),
            finding_count: row.try_get("last_scan_finding_count")?,
            critical_count: row.try_get("last_scan_critical_count")?,
            high_count: row.try_get("last_scan_high_count")?,
        }),
        None => None,
    };
    Ok(TargetSummary {
        id: row.try_get::<Uuid, _>("id")?.to_string(),
        engagement_id: row.try_get::<Uuid, _>("engagement_id")?.to_string(),
        customer_name: row.try_get("customer_name")?,
        engagement_name: row.try_get("engagement_name")?,
        name: row.try_get("name")?,
        base_url: row.try_get("base_url")?,
        scope_hosts: serde_json::from_value(scope_hosts).unwrap_or_default(),
        engine: row.try_get("engine")?,
        max_pages: row.try_get("max_pages")?,
        active_checks: row.try_get("active_checks")?,
        credential_profile_id: row
            .try_get::<Option<Uuid>, _>("credential_profile_id")?
            .map(|id| id.to_string()),
        credential_profile_name: row.try_get("credential_profile_name")?,
        notes: row.try_get("notes")?,
        scan_count: row.try_get("scan_count")?,
        last_scan,
        created_by: row.try_get("created_by")?,
        created_at: format_timestamp(row.try_get("created_at")?),
        updated_at: format_timestamp(row.try_get("updated_at")?),
    })
}
