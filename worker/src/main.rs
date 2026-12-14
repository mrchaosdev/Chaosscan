use std::{
    sync::Arc,
    time::{Duration, Instant},
};

use anyhow::{anyhow, Context, Result};
use rulescan_backend::{
    config::AppConfig,
    db::{Database, LostJobPolicy, ScanJobRecord},
    logging,
    nikto::nikto_scan_target,
    nmap::nmap_scan_target,
    rules::RuleSet,
    scanner::{scan_target_with_progress, ScanProgressEvent},
    zap::zap_scan_target,
};
use tokio::{
    sync::watch,
    time::{sleep, timeout},
};
use tracing::Instrument;

enum ScanOutcome<T> {
    Finished(T),
    Canceled,
    LeaseLost,
    Shutdown,
}

const MAX_BACKOFF: Duration = Duration::from_secs(30);

#[tokio::main]
async fn main() -> Result<()> {
    logging::init("info,sqlx::postgres::notice=warn");

    let config = AppConfig::from_env();
    let rules = Arc::new(RuleSet::load(&config.rules_path)?);
    let worker_id = worker_id();

    if config.credential_key.is_none() {
        tracing::warn!(
            "RULESCAN_CREDENTIAL_KEY is not set: custom_headers/login_config (cookies, \
             bearer tokens, login passwords) will be stored and read in plaintext. Set it \
             before running authenticated scans against real customer targets."
        );
    }
    if config.worker_heartbeat_stale_secs < (config.worker_heartbeat_secs as i64) * 3 {
        tracing::warn!(
            heartbeat_secs = config.worker_heartbeat_secs,
            heartbeat_stale_secs = config.worker_heartbeat_stale_secs,
            "RULESCAN_WORKER_HEARTBEAT_STALE_SECS is under 3 heartbeat intervals; a slow \
             database round-trip could get a healthy job requeued"
        );
    }

    let shutdown = shutdown_signal();
    let database_url = config
        .database_url
        .as_deref()
        .ok_or_else(|| anyhow!("DATABASE_URL is required for rulescan-worker"))?;
    let Some(db) = connect_with_retry(database_url, shutdown.clone()).await else {
        tracing::info!("shutdown requested before the database became reachable");
        return Ok(());
    };
    db.migrate().await?;

    tracing::info!(
        worker_id = %worker_id,
        poll_secs = config.worker_poll_secs,
        heartbeat_secs = config.worker_heartbeat_secs,
        heartbeat_stale_secs = config.worker_heartbeat_stale_secs,
        max_attempts = config.job_max_attempts,
        queued_stale_secs = config.queued_job_stale_secs,
        max_scan_secs = config.max_scan_secs,
        active_rule_timeout_secs = config.active_rule_timeout_secs,
        worker_engines = ?config.worker_engines,
        rules = rules.active_count(),
        "RuleScan worker started"
    );

    // Backdated so the first loop iteration is eligible to purge right away
    // rather than waiting a full interval after a fresh worker restart.
    let mut last_credential_purge =
        Instant::now() - Duration::from_secs(config.credential_purge_interval_secs);
    let mut backoff = Backoff::new(Duration::from_secs(1), MAX_BACKOFF);

    while !*shutdown.borrow() {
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

        let claimed = db
            .claim_next_job(
                &config.worker_engines,
                &worker_id,
                config.credential_key.as_ref(),
            )
            .await;
        match claimed {
            Ok(Some(job)) => {
                backoff.reset();
                let scan_id = job.id;
                if let Err(error) =
                    process_job(job, &config, &rules, &db, &worker_id, shutdown.clone()).await
                {
                    let message = format!("Worker error: {error}");
                    tracing::error!(scan_id = %scan_id, error = %error, "scan job worker error");
                    if let Err(mark_error) = db.mark_failed(scan_id, &worker_id, &message).await {
                        tracing::error!(
                            scan_id = %scan_id,
                            error = %mark_error,
                            "failed to persist scan job worker error"
                        );
                    }
                }
            }
            Ok(None) => {
                backoff.reset();
                idle(Duration::from_secs(config.worker_poll_secs), shutdown.clone()).await;
            }
            Err(error) => {
                let delay = backoff.next_delay();
                tracing::warn!(
                    error = %error,
                    retry_in_secs = delay.as_secs_f32(),
                    "failed to claim next job; backing off"
                );
                idle(delay, shutdown.clone()).await;
            }
        }
    }

    tracing::info!(worker_id = %worker_id, "worker shut down cleanly");
    Ok(())
}

async fn process_job(
    job: ScanJobRecord,
    config: &AppConfig,
    rules: &RuleSet,
    db: &Database,
    worker_id: &str,
    shutdown: watch::Receiver<bool>,
) -> Result<()> {
    tracing::info!(
        scan_id = %job.id,
        status = %job.status,
        target = %job.target_url,
        attempt = job.attempt_count,
        "claimed scan job"
    );

    if job.options.active_checks && !job.authorized {
        db.mark_failed(
            job.id,
            worker_id,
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
    let lease_future = keep_lease(
        db.clone(),
        scan_id,
        worker_id.to_string(),
        Duration::from_secs(config.worker_heartbeat_secs),
    );
    let shutdown_future = wait_for_shutdown(shutdown);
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
            _ = lease_future => ScanOutcome::LeaseLost,
            _ = shutdown_future => ScanOutcome::Shutdown,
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
        Ok(ScanOutcome::LeaseLost) => {
            if db.is_scan_canceled(job.id).await? {
                tracing::info!(scan_id = %job.id, "canceled scan job");
            } else {
                tracing::warn!(
                    scan_id = %job.id,
                    "lost the lease on this job (heartbeat missed or job reassigned); \
                     abandoning it without writing results"
                );
            }
        }
        Ok(ScanOutcome::Shutdown) => {
            let released = db
                .release_job(
                    job.id,
                    worker_id,
                    "Worker shut down mid-scan; job returned to the queue",
                )
                .await
                .with_context(|| format!("failed to release job {} on shutdown", job.id))?;
            tracing::info!(scan_id = %job.id, released, "released scan job for shutdown");
        }
        Ok(ScanOutcome::Finished(Ok(mut report))) => {
            report.scan_id = Some(job.id.to_string());
            let pages = report.pages.len();
            let findings = report.findings.len();
            match db.complete_scan(&report, worker_id).await {
                Ok(true) => tracing::info!(scan_id = %job.id, pages, findings, "completed scan job"),
                Ok(false) => tracing::warn!(
                    scan_id = %job.id,
                    "scan finished after it was canceled or reassigned; result discarded"
                ),
                Err(error) => {
                    tracing::error!(
                        scan_id = %job.id,
                        error = %error,
                        "failed to persist completed scan report"
                    );
                    let message = format!("Failed to persist scan report: {error}");
                    db.mark_failed(job.id, worker_id, &message)
                        .await
                        .with_context(|| {
                            format!("failed to persist completion error for job {}", job.id)
                        })?;
                }
            }
        }
        Ok(ScanOutcome::Finished(Err(error))) => {
            let message = error.to_string();
            let recorded = db
                .mark_failed(job.id, worker_id, &message)
                .await
                .with_context(|| format!("failed to persist failure for job {}", job.id))?;
            tracing::warn!(scan_id = %job.id, error = %message, recorded, "failed scan job");
        }
        Err(_elapsed) => {
            let recorded = db
                .mark_failed(
                    job.id,
                    worker_id,
                    "Scan timed out — exceeded maximum scan duration",
                )
                .await
                .with_context(|| format!("failed to mark timeout for job {}", job.id))?;
            tracing::warn!(
                scan_id = %job.id,
                limit_secs = scan_limit.as_secs(),
                recorded,
                "scan job timed out"
            );
        }
    }

    Ok(())
}

async fn expire_stale_jobs(db: &Database, config: &AppConfig) -> Result<()> {
    let sweep = db
        .recover_lost_jobs(LostJobPolicy {
            heartbeat_stale_secs: config.worker_heartbeat_stale_secs,
            legacy_progress_stale_secs: config.stale_job_secs,
            legacy_max_age_since_queued_secs: config.queued_job_stale_secs,
            max_attempts: config.job_max_attempts,
        })
        .await?;
    let expired_queued = db
        .fail_stale_queued_jobs(config.queued_job_stale_secs)
        .await?;

    if sweep.requeued > 0 || sweep.dead_lettered > 0 || expired_queued > 0 {
        tracing::warn!(
            requeued = sweep.requeued,
            dead_lettered = sweep.dead_lettered,
            expired_queued,
            "recovered jobs from lost workers"
        );
    }

    Ok(())
}

async fn keep_lease(db: Database, scan_id: uuid::Uuid, worker_id: String, interval: Duration) {
    loop {
        sleep(interval).await;
        match db.heartbeat(scan_id, &worker_id).await {
            Ok(true) => {}
            Ok(false) => return,
            Err(error) => {
                tracing::warn!(scan_id = %scan_id, error = %error, "failed to renew job lease");
            }
        }
    }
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

async fn wait_for_shutdown(mut shutdown: watch::Receiver<bool>) {
    if shutdown.wait_for(|requested| *requested).await.is_err() {
        std::future::pending::<()>().await;
    }
}

async fn idle(duration: Duration, shutdown: watch::Receiver<bool>) {
    tokio::select! {
        _ = sleep(duration) => {}
        _ = wait_for_shutdown(shutdown) => {}
    }
}

async fn connect_with_retry(
    database_url: &str,
    shutdown: watch::Receiver<bool>,
) -> Option<Database> {
    let mut backoff = Backoff::new(Duration::from_secs(1), MAX_BACKOFF);
    loop {
        match Database::connect(database_url).await {
            Ok(db) => return Some(db),
            Err(error) => {
                let delay = backoff.next_delay();
                tracing::warn!(
                    error = %format!("{error:#}"),
                    retry_in_secs = delay.as_secs_f32(),
                    "database unreachable; retrying"
                );
                idle(delay, shutdown.clone()).await;
                if *shutdown.borrow() {
                    return None;
                }
            }
        }
    }
}

fn shutdown_signal() -> watch::Receiver<bool> {
    let (sender, receiver) = watch::channel(false);
    tokio::spawn(async move {
        wait_for_os_signal().await;
        tracing::info!("shutdown signal received; finishing up");
        let _ = sender.send(true);
        std::future::pending::<()>().await;
    });
    receiver
}

#[cfg(unix)]
async fn wait_for_os_signal() {
    use tokio::signal::unix::{signal, SignalKind};
    let ctrl_c = tokio::signal::ctrl_c();
    match signal(SignalKind::terminate()) {
        Ok(mut sigterm) => {
            tokio::select! {
                _ = ctrl_c => {}
                _ = sigterm.recv() => {}
            }
        }
        Err(error) => {
            tracing::warn!(error = %error, "could not install SIGTERM handler; Ctrl+C only");
            let _ = ctrl_c.await;
        }
    }
}

#[cfg(not(unix))]
async fn wait_for_os_signal() {
    if tokio::signal::ctrl_c().await.is_err() {
        std::future::pending::<()>().await;
    }
}

fn worker_id() -> String {
    let host = std::env::var("HOSTNAME")
        .or_else(|_| std::env::var("COMPUTERNAME"))
        .ok()
        .map(|value| value.trim().to_string())
        .filter(|value| !value.is_empty())
        .unwrap_or_else(|| "worker".to_string());
    let suffix = uuid::Uuid::new_v4().simple().to_string();
    format!("{host}-{}", &suffix[..8])
}

struct Backoff {
    initial: Duration,
    max: Duration,
    current: Duration,
}

impl Backoff {
    fn new(initial: Duration, max: Duration) -> Self {
        Self {
            initial,
            max,
            current: initial,
        }
    }

    fn next_delay(&mut self) -> Duration {
        let delay = self.current;
        self.current = (self.current * 2).min(self.max);
        delay
    }

    fn reset(&mut self) {
        self.current = self.initial;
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

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn backoff_doubles_up_to_the_cap_and_resets() {
        let mut backoff = Backoff::new(Duration::from_secs(1), Duration::from_secs(5));
        let delays: Vec<u64> = (0..5).map(|_| backoff.next_delay().as_secs()).collect();
        assert_eq!(delays, vec![1, 2, 4, 5, 5]);
        backoff.reset();
        assert_eq!(backoff.next_delay(), Duration::from_secs(1));
    }

    #[test]
    fn worker_ids_are_unique_per_process_start() {
        assert_ne!(worker_id(), worker_id());
    }
}
