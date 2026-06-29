use std::{sync::Arc, time::Duration};

use anyhow::{anyhow, Context, Result};
use rulescan_backend::{
    config::AppConfig,
    db::{Database, ScanJobRecord},
    rules::RuleSet,
    scanner::{scan_target_with_progress, ScanProgressEvent},
    zap::zap_scan_target,
};
use tokio::time::{sleep, timeout};
use tracing_subscriber::EnvFilter;

#[tokio::main]
async fn main() -> Result<()> {
    tracing_subscriber::fmt()
        .with_env_filter(EnvFilter::try_from_default_env().unwrap_or_else(|_| "info".into()))
        .init();

    let config = AppConfig::from_env();
    let rules = Arc::new(RuleSet::load(&config.rules_path)?);
    let database_url = config
        .database_url
        .as_deref()
        .ok_or_else(|| anyhow!("DATABASE_URL is required for rulescan-worker"))?;
    let db = Database::connect(database_url).await?;
    db.migrate().await?;

    let requeued = db.requeue_stale_running_jobs(config.stale_job_secs).await?;
    tracing::info!(
        poll_secs = config.worker_poll_secs,
        stale_secs = config.stale_job_secs,
        rules = rules.active_count(),
        requeued,
        "RuleScan worker started"
    );

    loop {
        match db.claim_next_job().await? {
            Some(job) => process_job(job, &config, &rules, &db).await?,
            None => sleep(Duration::from_secs(config.worker_poll_secs)).await,
        }
    }
}

async fn process_job(
    job: ScanJobRecord,
    config: &AppConfig,
    rules: &RuleSet,
    db: &Database,
) -> Result<()> {
    tracing::info!(
        scan_id = %job.id,
        status = %job.status,
        target = %job.target_url,
        "claimed scan job"
    );

    if job.options.active_checks && !job.authorized {
        db.mark_failed(
            job.id,
            "activeChecks requires authorized=true for the target scope",
        )
        .await?;
        return Ok(());
    }

    // Hard ceiling: active scans can make 500+ sequential HTTP requests; cap at 20 min.
    let scan_secs = (config.stale_job_secs.saturating_sub(60).max(1200)) as u64;
    let scan_limit = Duration::from_secs(scan_secs);
    let scan_id = job.id;
    let target_url = job.target_url.clone();
    let options = job.options.clone();
    let engine = options.engine.clone();
    let scan_future = async {
        if engine == "zap" {
            let progress_db = db.clone();
            zap_scan_target(&target_url, options, config, move |event| {
                persist_progress(progress_db.clone(), scan_id, event)
            })
            .await
        } else {
            let progress_db = db.clone();
            scan_target_with_progress(&target_url, options, rules, config, move |event| {
                persist_progress(progress_db.clone(), scan_id, event)
            })
            .await
        }
    };

    match timeout(scan_limit, scan_future).await {
        Ok(Ok(mut report)) => {
            report.scan_id = Some(job.id.to_string());
            let pages = report.pages.len();
            let findings = report.findings.len();
            db.complete_scan(&report).await?;
            tracing::info!(
                scan_id = %job.id,
                pages,
                findings,
                "completed scan job"
            );
        }
        Ok(Err(error)) => {
            let message = error.to_string();
            db.mark_failed(job.id, &message)
                .await
                .with_context(|| format!("failed to persist failure for job {}", job.id))?;
            tracing::warn!(scan_id = %job.id, error = %message, "failed scan job");
        }
        Err(_elapsed) => {
            db.mark_failed(job.id, "Scan timed out — exceeded maximum scan duration")
                .await
                .with_context(|| format!("failed to mark timeout for job {}", job.id))?;
            tracing::warn!(scan_id = %job.id, limit_secs = scan_limit.as_secs(), "scan job timed out");
        }
    }

    Ok(())
}

async fn persist_progress(db: Database, scan_id: uuid::Uuid, event: ScanProgressEvent) {
    if let Err(error) = db
        .update_scan_progress(
            scan_id,
            &event.phase,
            event.percent,
            event.pages_seen as i32,
            event.pages_total as i32,
            &event.message,
        )
        .await
    {
        tracing::warn!(scan_id = %scan_id, error = %error, "failed to persist scan progress");
    }
}
