mod credential_profiles;
mod handlers;
mod internal_auth;
mod oob;
mod responses;
mod state;
mod targets;

use axum::{
    extract::Request,
    http::HeaderName,
    middleware,
    routing::{any, get, patch, post},
    Router,
};
use tower::ServiceBuilder;
use tower_http::{
    request_id::{MakeRequestUuid, PropagateRequestIdLayer, SetRequestIdLayer},
    trace::TraceLayer,
};

pub use state::AppState;

use handlers::{
    cancel_scan, create_scan_job, get_engagement_detail, get_rules, get_scan,
    get_scan_markdown_report, health, import_external_findings, list_engagements, list_scans,
    metrics, run_scan_compat, update_finding_workflow,
};
use credential_profiles::{
    create_credential_profile, delete_credential_profile, get_credential_profile,
    list_credential_profiles, update_credential_profile, validate_credential_profile,
};
use internal_auth::require_internal_token;
use oob::{oob_callback, oob_dtd, oob_hits};
use targets::{create_target, delete_target, get_target, launch_target_scan, list_targets, update_target};

const REQUEST_ID_HEADER: &str = "x-request-id";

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
        .route(
            "/api/targets",
            get(list_targets).post(create_target),
        )
        .route(
            "/api/targets/{target_id}",
            get(get_target).patch(update_target).delete(delete_target),
        )
        .route("/api/targets/{target_id}/scans", post(launch_target_scan))
        .route(
            "/api/credential-profiles",
            get(list_credential_profiles).post(create_credential_profile),
        )
        .route(
            "/api/credential-profiles/{profile_id}",
            get(get_credential_profile)
                .patch(update_credential_profile)
                .delete(delete_credential_profile),
        )
        .route(
            "/api/credential-profiles/{profile_id}/validate",
            post(validate_credential_profile),
        )
        .route("/api/internal/oob/hits", get(oob_hits))
        .route("/metrics", get(metrics))
        .layer(middleware::from_fn_with_state(
            state.clone(),
            require_internal_token,
        ));

    // OOB callback receivers are deliberately public and outside
    // `api_routes`/`require_internal_token`: they're what a vulnerable scan
    // *target* calls back to (proving blind SSRF/XXE/command-injection), so
    // the caller can never be expected to know our internal token.
    let oob_routes = Router::new()
        .route("/oob/cb/{token}", any(oob_callback))
        .route("/oob/dtd/{token}", any(oob_dtd));

    let request_id_header = HeaderName::from_static(REQUEST_ID_HEADER);

    // Order matters: ServiceBuilder applies layers top-to-bottom as the
    // request flows in, so SetRequestIdLayer must run before TraceLayer
    // builds its span (so the span can read the id), and
    // PropagateRequestIdLayer must run last to copy the id onto the
    // response.
    let tracing_middleware = ServiceBuilder::new()
        .layer(SetRequestIdLayer::new(
            request_id_header.clone(),
            MakeRequestUuid,
        ))
        .layer(TraceLayer::new_for_http().make_span_with(move |request: &Request| {
            let request_id = request
                .headers()
                .get(&request_id_header)
                .and_then(|v| v.to_str().ok())
                .unwrap_or("-")
                .to_string();
            tracing::info_span!(
                "http_request",
                request_id = %request_id,
                method = %request.method(),
                path = %request.uri().path(),
            )
        }))
        .layer(PropagateRequestIdLayer::new(HeaderName::from_static(
            REQUEST_ID_HEADER,
        )));

    Router::new()
        // Health check is always public
        .route("/health", get(health))
        .route("/api/health", get(health))
        .merge(api_routes)
        .merge(oob_routes)
        .layer(cors)
        .layer(tracing_middleware)
        .with_state(state)
}
