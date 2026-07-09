use std::{
    sync::Arc,
    time::{Duration, Instant},
};

use anyhow::{anyhow, Context, Result};
use rulescan_backend::{
    config::AppConfig,
    db::{Database, ScanJobRecord},
    logging,
    nikto::nikto_scan_target,
    nmap::nmap_scan_target,
    rules::RuleSet,
    scanner::{scan_target_with_progress, ScanProgressEvent},
    zap::zap_scan_target,
};
use tokio::time::{sleep, timeout};
use tracing::Instrument;

enum ScanOutcome<T> {
    Finished(T),
    Canceled,
}

#[tokio::main]
async fn main() -> Result<()> {
    logging::init("info,sqlx::postgres::notice=warn");

    let config = AppConfig::from_env();
    let rules = Arc::new(RuleSet::load(&config.rules_path)?);

    if config.credential_key.is_none() {
        tracing::warn!(
            "RULESCAN_CREDENTIAL_KEY is not set: custom_headers/login_config (cookies, \
             bearer tokens, login passwords) will be stored and read in plaintext. Set it \
             before running authenticated scans against real customer targets."
        );
    }
    let database_url = config
        .database_url
        .as_deref()
        .ok_or_else(|| anyhow!("DATABASE_URL is required for rulescan-worker"))?;
    let db = Database::connect(database_url).await?;
    db.migrate().await?;

    let expired_running = db
        .fail_stale_running_jobs(config.stale_job_secs, config.queued_job_stale_secs)
        .await?;
    let expired_queued = db
        .fail_stale_queued_jobs(config.queued_job_stale_secs)
        .await?;
    tracing::info!(
        poll_secs = config.worker_poll_secs,
        stale_secs = config.stale_job_secs,
        queued_stale_secs = config.queued_job_stale_secs,
        max_scan_secs = config.max_scan_secs,
        active_rule_timeout_secs = config.active_rule_timeout_secs,
        worker_engines = ?config.worker_engines,
        rules = rules.active_count(),
        expired_running,
        expired_queued,
        "RuleScan worker started"
    );

    // Backdated so the first loop iteration is eligible to purge right away
    // rather than waiting a full interval after a fresh worker restart.
    let mut last_credential_purge =
        Instant::now() - Duration::from_secs(config.credential_purge_interval_secs);

    loop {
        if let Err(error) = expire_stale_jobs(&db, &config).await {
            tracing::warn!(error = %error, "failed to expire stale jobs");
        }

        if config.credential_retention_days > 0
            && last_credential_purge.elapsed()
                >= Duration::from_secs(config.credential_purge_interval_secs)
        {
            last_credential_purge = Instant::now();
            match db
                .purge_expired_credentials(config.credential_retention_days)
                .await
            {
                Ok(purged) if purged > 0 => tracing::info!(
                    purged,
                    retention_days = config.credential_retention_days,
                    "purged expired scan credentials"
                ),
                Ok(_) => {}
                Err(error) => {
                    tracing::warn!(error = %error, "failed to purge expired credentials")
                }
            }
        }

        match db
            .claim_next_job(&config.worker_engines, config.credential_key.as_ref())
            .await?
        {
            Some(job) => {
                let scan_id = job.id;
                if let Err(error) = process_job(job, &config, &rules, &db).await {
                    let message = format!("Worker error: {error}");
                    tracing::error!(scan_id = %scan_id, error = %error, "scan job worker error");
                    if let Err(mark_error) = db.mark_failed(scan_id, &message).await {
                        tracing::error!(
                            scan_id = %scan_id,
                            error = %mark_error,
                            "failed to persist scan job worker error"
                        );
                    }
                }
            }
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

    let scan_limit = Duration::from_secs(config.max_scan_secs.max(30));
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
        } else if engine == "nmap" {
            let progress_db = db.clone();
            nmap_scan_target(&target_url, options, config, move |event| {
                persist_progress(progress_db.clone(), scan_id, event)
            })
            .await
        } else if engine == "nikto" {
            let progress_db = db.clone();
            nikto_scan_target(&target_url, options, config, move |event| {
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

    let cancel_future = wait_for_cancel(db.clone(), scan_id);
    // Instrumenting here (rather than just passing `scan_id` to individual
    // `tracing::info!` calls, as this function already does) means every
    // log line emitted anywhere during the scan — including deep inside
    // `scanner.rs`'s crawl/active-check internals, which have no notion of
    // a database scan id — automatically carries `scan_id` via the span
    // context, without threading it through every function signature.
    let run_future = async {
        tokio::select! {
            result = scan_future => ScanOutcome::Finished(result),
            _ = cancel_future => ScanOutcome::Canceled,
        }
    }
    .instrument(tracing::info_span!("scan", scan_id = %scan_id));

    match timeout(scan_limit, run_future).await {
        Ok(ScanOutcome::Canceled) => {
            db.cancel_scan(job.id, "Cancellation acknowledged by worker")
                .await
                .with_context(|| format!("failed to persist cancellation for job {}", job.id))?;
            tracing::info!(scan_id = %job.id, "canceled scan job");
        }
        Ok(ScanOutcome::Finished(Ok(mut report))) => {
            if db.is_scan_canceled(job.id).await? {
                tracing::info!(scan_id = %job.id, "scan job finished after cancellation");
                return Ok(());
            }
            report.scan_id = Some(job.id.to_string());
            let pages = report.pages.len();
            let findings = report.findings.len();
            if let Err(error) = db.complete_scan(&report).await {
                let message = format!("Failed to persist scan report: {error}");
                db.mark_failed(job.id, &message).await.with_context(|| {
                    format!("failed to persist completion error for job {}", job.id)
                })?;
                tracing::error!(
                    scan_id = %job.id,
                    error = %error,
                    "failed to persist completed scan report"
                );
                return Ok(());
            }
            if db.is_scan_canceled(job.id).await? {
                tracing::info!(scan_id = %job.id, "scan job persisted no-op after cancellation");
                return Ok(());
            }
            tracing::info!(
                scan_id = %job.id,
                pages,
                findings,
                "completed scan job"
            );
        }
        Ok(ScanOutcome::Finished(Err(error))) => {
            if db.is_scan_canceled(job.id).await? {
                tracing::info!(scan_id = %job.id, "scan job error after cancellation");
                return Ok(());
            }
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

async fn expire_stale_jobs(db: &Database, config: &AppConfig) -> Result<()> {
    let expired_running = db
        .fail_stale_running_jobs(config.stale_job_secs, config.queued_job_stale_secs)
        .await?;
    let expired_queued = db
        .fail_stale_queued_jobs(config.queued_job_stale_secs)
        .await?;

    if expired_running > 0 || expired_queued > 0 {
        tracing::warn!(expired_running, expired_queued, "expired stale scan jobs");
    }

    Ok(())
}

async fn wait_for_cancel(db: Database, scan_id: uuid::Uuid) {
    loop {
        match db.is_scan_canceled(scan_id).await {
            Ok(true) => return,
            Ok(false) => sleep(Duration::from_secs(1)).await,
            Err(error) => {
                tracing::warn!(scan_id = %scan_id, error = %error, "failed to check cancellation");
                sleep(Duration::from_secs(2)).await;
            }
        }
    }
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
