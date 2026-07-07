mod handlers;
mod internal_auth;
mod responses;
mod state;

use axum::{
    middleware,
    routing::{get, patch, post},
    Router,
};
use tower_http::trace::TraceLayer;

pub use state::AppState;

use handlers::{
    cancel_scan, create_scan_job, get_engagement_detail, get_rules, get_scan,
    get_scan_markdown_report, health, import_external_findings, list_engagements, list_scans,
    run_scan_compat, update_finding_workflow,
};
use internal_auth::require_internal_token;

pub fn router(state: AppState) -> Router {
    let cors = state.cors_layer();

    // Protected API routes — require X-Rulescan-Internal-Token when configured
    let api_routes = Router::new()
        .route("/api/rules", get(get_rules))
        .route("/api/scan", post(run_scan_compat))
        .route("/api/scan-jobs", post(create_scan_job))
        .route("/api/scan-jobs/{scan_id}", get(get_scan))
        .route("/api/engagements", get(list_engagements))
        .route(
            "/api/engagements/{engagement_id}",
            get(get_engagement_detail),
        )
        .route("/api/scans", get(list_scans))
        .route("/api/scans/{scan_id}", get(get_scan))
        .route("/api/scans/{scan_id}/cancel", post(cancel_scan))
        .route(
            "/api/scans/{scan_id}/report.md",
            get(get_scan_markdown_report),
        )
        .route(
            "/api/scans/{scan_id}/findings/{finding_id}",
            patch(update_finding_workflow),
        )
        .route(
            "/api/scans/{scan_id}/external-findings",
            post(import_external_findings),
        )
        .layer(middleware::from_fn_with_state(
            state.clone(),
            require_internal_token,
        ));

    Router::new()
        // Health check is always public
        .route("/health", get(health))
        .route("/api/health", get(health))
        .merge(api_routes)
        .layer(cors)
        .layer(TraceLayer::new_for_http())
        .with_state(state)
}
