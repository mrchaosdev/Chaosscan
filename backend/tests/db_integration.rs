use std::{collections::HashMap, sync::OnceLock};

use rulescan_backend::{
    db::{
        CredentialProfileDraft, CredentialSecrets, Database, EngagementDraft, LostJobPolicy,
        ScanRunDraft, TargetDraft,
    },
    scanner::{LoginConfig, ScanOptions},
};
use sqlx::PgPool;
use tokio::sync::Mutex;
use uuid::Uuid;

const KEY: [u8; 32] = [42u8; 32];

fn scan_runs_table_lock() -> &'static Mutex<()> {
    static LOCK: OnceLock<Mutex<()>> = OnceLock::new();
    LOCK.get_or_init(|| Mutex::new(()))
}

async fn connect() -> Option<(Database, PgPool)> {
    let Ok(url) = std::env::var("TEST_DATABASE_URL") else {
        eprintln!("TEST_DATABASE_URL not set; skipping database integration test");
        return None;
    };
    let db = Database::connect(&url).await.expect("connect to TEST_DATABASE_URL");
    db.migrate().await.expect("run migrations");
    let pool = PgPool::connect(&url).await.expect("raw pool");
    Some((db, pool))
}

fn options(engine: &str) -> ScanOptions {
    ScanOptions {
        max_pages: 5,
        active_checks: false,
        engine: engine.to_string(),
        custom_headers: HashMap::new(),
        login: None,
        secondary_login: None,
    }
}

async fn queue_job(db: &Database, engine: &str, target_id: Option<Uuid>, profile: Option<Uuid>) -> Uuid {
    let options = options(engine);
    let target_url = format!("https://{engine}.example.com/");
    db.create_scan_run(
        ScanRunDraft {
            target_url: &target_url,
            options: &options,
            authorized: true,
            created_by: Some("integration-test"),
            engagement_id: None,
            customer_name: None,
            engagement_name: None,
            authorized_by: None,
            scope_hosts: &[],
            scan_engine: engine,
            target_id,
            credential_profile_id: profile,
        },
        None,
    )
    .await
    .expect("create scan run")
}

fn unique_engine(label: &str) -> String {
    format!("test-{label}-{}", &Uuid::new_v4().simple().to_string()[..8])
}

async fn status_of(pool: &PgPool, id: Uuid) -> (String, Option<String>, i32, Option<String>) {
    sqlx::query_as::<_, (String, Option<String>, i32, Option<String>)>(
        "SELECT status, worker_id, attempt_count, error_message FROM scan_runs WHERE id = $1",
    )
    .bind(id)
    .fetch_one(pool)
    .await
    .unwrap()
}

async fn make_heartbeat_stale(pool: &PgPool, id: Uuid) {
    sqlx::query("UPDATE scan_runs SET heartbeat_at = now() - INTERVAL '1 hour' WHERE id = $1")
        .bind(id)
        .execute(pool)
        .await
        .unwrap();
}

fn policy(max_attempts: i32) -> LostJobPolicy {
    LostJobPolicy {
        heartbeat_stale_secs: 60,
        legacy_progress_stale_secs: 60,
        legacy_max_age_since_queued_secs: 86_400,
        max_attempts,
    }
}

#[tokio::test]
async fn lost_workers_are_requeued_then_dead_lettered() {
    let _guard = scan_runs_table_lock().lock().await;
    let Some((db, pool)) = connect().await else { return };
    let engine = unique_engine("lease");
    let engines = vec![engine.clone()];
    let id = queue_job(&db, &engine, None, None).await;

    let job = db.claim_next_job(&engines, "w1", None).await.unwrap().expect("claim");
    assert_eq!((job.id, job.attempt_count), (id, 1));
    assert!(db.heartbeat(id, "w1").await.unwrap());
    assert!(!db.heartbeat(id, "w2").await.unwrap(), "only the owner renews");

    let sweep = db.recover_lost_jobs(policy(2)).await.unwrap();
    assert_eq!(status_of(&pool, id).await.0, "running");
    assert_eq!(sweep.dead_lettered, 0);

    make_heartbeat_stale(&pool, id).await;
    let sweep = db.recover_lost_jobs(policy(2)).await.unwrap();
    assert!(sweep.requeued >= 1);
    let (status, worker, attempts, _) = status_of(&pool, id).await;
    assert_eq!((status.as_str(), worker, attempts), ("queued", None, 1));

    let job = db.claim_next_job(&engines, "w2", None).await.unwrap().expect("reclaim");
    assert_eq!(job.attempt_count, 2);
    assert!(!db.heartbeat(id, "w1").await.unwrap());
    assert!(!db.mark_failed(id, "w1", "zombie failure").await.unwrap());
    assert_eq!(status_of(&pool, id).await.0, "running", "a lost worker can't fail the new owner's run");

    make_heartbeat_stale(&pool, id).await;
    let sweep = db.recover_lost_jobs(policy(2)).await.unwrap();
    assert!(sweep.dead_lettered >= 1);
    let (status, _, _, error) = status_of(&pool, id).await;
    assert_eq!(status, "failed");
    assert!(error.unwrap().contains("dead-lettered"));

    let report = db.get_scan(id).await.unwrap().unwrap();
    let phases: Vec<_> = report
        .progress_log
        .iter()
        .map(|event| event.message.as_str())
        .collect();
    assert!(phases.iter().any(|m| m.contains("requeued for attempt 2 of 2")));
    assert!(phases.iter().any(|m| m.contains("giving up")));
}

#[tokio::test]
async fn graceful_release_returns_the_job_without_spending_an_attempt() {
    let _guard = scan_runs_table_lock().lock().await;
    let Some((db, pool)) = connect().await else { return };
    let engine = unique_engine("release");
    let engines = vec![engine.clone()];
    let id = queue_job(&db, &engine, None, None).await;

    db.claim_next_job(&engines, "w1", None).await.unwrap().expect("claim");
    assert!(!db.release_job(id, "someone-else", "nope").await.unwrap());
    assert!(db.release_job(id, "w1", "shutting down").await.unwrap());
    let (status, worker, attempts, _) = status_of(&pool, id).await;
    assert_eq!((status.as_str(), worker, attempts), ("queued", None, 0));

    let job = db.claim_next_job(&engines, "w2", None).await.unwrap().expect("reclaim");
    assert_eq!(job.attempt_count, 1);
}

#[tokio::test]
async fn jobs_from_pre_lease_workers_fall_back_to_progress_age() {
    let _guard = scan_runs_table_lock().lock().await;
    let Some((db, pool)) = connect().await else { return };
    let engine = unique_engine("legacy");
    let id = queue_job(&db, &engine, None, None).await;
    db.claim_next_job(&[engine], "w1", None).await.unwrap().expect("claim");

    sqlx::query(
        "UPDATE scan_runs SET heartbeat_at = NULL, last_progress_at = now() - INTERVAL '1 hour'
         WHERE id = $1",
    )
    .bind(id)
    .execute(&pool)
    .await
    .unwrap();
    db.recover_lost_jobs(policy(3)).await.unwrap();
    assert_eq!(status_of(&pool, id).await.0, "queued");
}

fn login(username: &str, password: &str) -> LoginConfig {
    serde_json::from_value(serde_json::json!({
        "loginUrl": "/login",
        "username": username,
        "password": password,
    }))
    .unwrap()
}

#[tokio::test]
async fn credential_profiles_and_targets_round_trip() {
    let _guard = scan_runs_table_lock().lock().await;
    let Some((db, pool)) = connect().await else { return };
    let suffix = &Uuid::new_v4().simple().to_string()[..8];
    let engagement_id = db
        .get_or_create_engagement(EngagementDraft {
            customer_name: format!("Customer {suffix}"),
            engagement_name: "Integration".to_string(),
            authorized_by: None,
            scope_hosts: vec![format!("{suffix}.example.com")],
            notes: None,
            created_by: None,
        })
        .await
        .unwrap();

    let secrets = CredentialSecrets {
        custom_headers: HashMap::from([("X-Api-Key".to_string(), "sk_live_abc".to_string())]),
        login: Some(login("alice", "hunter2")),
        secondary_login: Some(login("bob", "correct horse")),
    };
    let profile_id = db
        .create_credential_profile(
            CredentialProfileDraft {
                name: format!("Admin {suffix}"),
                description: Some("staging admin".to_string()),
                engagement_id: Some(engagement_id),
                created_by: Some("tester".to_string()),
            },
            &secrets,
            &KEY,
        )
        .await
        .unwrap();

    let row_text: String = sqlx::query_scalar(
        "SELECT row_to_json(cp)::text FROM credential_profiles cp WHERE id = $1",
    )
    .bind(profile_id)
    .fetch_one(&pool)
    .await
    .unwrap();
    for secret in ["sk_live_abc", "hunter2", "correct horse"] {
        assert!(!row_text.contains(secret), "row leaked {secret}");
    }

    let summary = db.get_credential_profile(profile_id).await.unwrap().unwrap();
    assert_eq!(summary.header_names, vec!["X-Api-Key"]);
    assert_eq!(summary.login_username.as_deref(), Some("alice"));
    assert_eq!(summary.secondary_login_username.as_deref(), Some("bob"));
    assert_eq!(summary.engagement_id, Some(engagement_id.to_string()));

    let (decrypted, bound) = db
        .load_credential_secrets(profile_id, Some(&KEY))
        .await
        .unwrap()
        .unwrap();
    assert_eq!(decrypted.login.unwrap().password, "hunter2");
    assert_eq!(bound, Some(engagement_id));
    assert!(db.load_credential_secrets(profile_id, Some(&[1u8; 32])).await.is_err());
    assert!(db.load_credential_secrets(profile_id, None).await.is_err());

    db.record_credential_validation(profile_id, true, "Signed in as alice", "https://x/")
        .await
        .unwrap();
    assert_eq!(
        db.get_credential_profile(profile_id).await.unwrap().unwrap().last_validation_ok,
        Some(true)
    );

    let rename = |name: &str| CredentialProfileDraft {
        name: name.to_string(),
        description: None,
        engagement_id: Some(engagement_id),
        created_by: None,
    };
    assert!(db
        .update_credential_profile(profile_id, rename("Renamed"), None, Some(&KEY))
        .await
        .unwrap());
    let renamed = db.get_credential_profile(profile_id).await.unwrap().unwrap();
    assert_eq!((renamed.name.as_str(), renamed.last_validation_ok), ("Renamed", Some(true)));

    let replacement = CredentialSecrets {
        custom_headers: HashMap::from([("Cookie".to_string(), "s=2".to_string())]),
        ..Default::default()
    };
    db.update_credential_profile(profile_id, rename("Renamed"), Some(&replacement), Some(&KEY))
        .await
        .unwrap();
    let replaced = db.get_credential_profile(profile_id).await.unwrap().unwrap();
    assert_eq!(replaced.header_names, vec!["Cookie"]);
    assert_eq!((replaced.login_username, replaced.last_validation_ok), (None, None));

    let base_url = format!("https://{suffix}.example.com/");
    let target_id = db
        .create_target(TargetDraft {
            engagement_id,
            name: "Portal".to_string(),
            base_url: base_url.clone(),
            scope_hosts: vec![format!("{suffix}.example.com")],
            engine: "rulescan".to_string(),
            max_pages: 40,
            active_checks: false,
            credential_profile_id: Some(profile_id),
            notes: None,
            created_by: None,
        })
        .await
        .unwrap();
    assert_eq!(
        db.find_target_by_url(engagement_id, &base_url.to_uppercase(), None)
            .await
            .unwrap(),
        Some(target_id),
        "duplicate check is case-insensitive"
    );
    assert_eq!(
        db.find_target_by_url(engagement_id, &base_url, Some(target_id))
            .await
            .unwrap(),
        None
    );

    let listed = db.list_targets(Some(engagement_id)).await.unwrap();
    assert_eq!(listed.len(), 1);
    assert_eq!(listed[0].credential_profile_name.as_deref(), Some("Renamed"));
    assert!(listed[0].last_scan.is_none());

    let scan_id = queue_job(&db, &unique_engine("target"), Some(target_id), Some(profile_id)).await;
    let target = db.get_target(target_id).await.unwrap().unwrap();
    assert_eq!(target.scan_count, 1);
    assert_eq!(target.last_scan.unwrap().id, scan_id.to_string());
    let profile = db.get_credential_profile(profile_id).await.unwrap().unwrap();
    assert_eq!((profile.target_count, profile.scan_count), (1, 1));

    assert!(db.delete_credential_profile(profile_id).await.unwrap());
    let target = db.get_target(target_id).await.unwrap().unwrap();
    assert_eq!(target.credential_profile_id, None);

    assert!(db.delete_target(target_id).await.unwrap());
    let orphan: Option<Uuid> = sqlx::query_scalar("SELECT target_id FROM scan_runs WHERE id = $1")
        .bind(scan_id)
        .fetch_one(&pool)
        .await
        .unwrap();
    assert_eq!(orphan, None);
    assert!(db.get_scan(scan_id).await.unwrap().is_some());
}
