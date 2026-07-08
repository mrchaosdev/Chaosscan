use std::{collections::HashMap, net::SocketAddr};

use axum::{
    body::Bytes,
    extract::{ConnectInfo, Path, Query, State},
    http::{HeaderMap, Method, StatusCode},
    response::{IntoResponse, Response},
    Json,
};
use chrono::Utc;

use super::state::AppState;
use crate::oob::OobHit;

const MAX_BODY_SAMPLE: usize = 500;
const CAPTURED_HEADERS: &[&str] = &["user-agent", "content-type", "x-forwarded-for"];

/// Public, unauthenticated: this is what a vulnerable *target* calls back
/// to, so it can't require the internal token. Records the hit and returns
/// a harmless 200 regardless of method/path/body — this endpoint's only job
/// is proof-of-callback, not doing anything with what's sent.
pub(super) async fn oob_callback(
    State(state): State<AppState>,
    Path(token): Path<String>,
    method: Method,
    ConnectInfo(addr): ConnectInfo<SocketAddr>,
    headers: HeaderMap,
    body: Bytes,
) -> StatusCode {
    state.oob_store.record(&token, build_hit(&method, "/oob/cb", addr, &headers, &body));
    StatusCode::NO_CONTENT
}

/// Public, unauthenticated: serves a minimal valid external DTD document so
/// XML parsers that fetch it (the blind-XXE-via-external-DTD technique)
/// don't choke on a malformed response — the fetch itself, recorded below,
/// is the confirmation signal, not the DTD's content.
pub(super) async fn oob_dtd(
    State(state): State<AppState>,
    Path(token): Path<String>,
    method: Method,
    ConnectInfo(addr): ConnectInfo<SocketAddr>,
    headers: HeaderMap,
    body: Bytes,
) -> Response {
    state.oob_store.record(&token, build_hit(&method, "/oob/dtd", addr, &headers, &body));
    (
        StatusCode::OK,
        [("content-type", "application/xml-dtd")],
        "<!-- rulescan oob confirmation -->",
    )
        .into_response()
}

#[derive(serde::Deserialize)]
pub(super) struct OobHitsQuery {
    tokens: String,
}

/// Protected by `require_internal_token` (mounted alongside the rest of
/// `api_routes`) — this is queried by the scanner itself after active
/// checks finish, never by an external target.
pub(super) async fn oob_hits(
    State(state): State<AppState>,
    Query(query): Query<OobHitsQuery>,
) -> Json<HashMap<String, Vec<OobHit>>> {
    let tokens: Vec<String> = query
        .tokens
        .split(',')
        .map(str::trim)
        .filter(|value| !value.is_empty())
        .map(ToString::to_string)
        .collect();
    Json(state.oob_store.hits_for(&tokens))
}

fn build_hit(
    method: &Method,
    path_prefix: &str,
    addr: SocketAddr,
    headers: &HeaderMap,
    body: &Bytes,
) -> OobHit {
    let source = headers
        .get("x-forwarded-for")
        .and_then(|v| v.to_str().ok())
        .map(|v| v.split(',').next().unwrap_or(v).trim().to_string())
        .unwrap_or_else(|| addr.ip().to_string());

    let headers_summary = CAPTURED_HEADERS
        .iter()
        .filter_map(|name| {
            headers
                .get(*name)
                .and_then(|v| v.to_str().ok())
                .map(|v| format!("{name}: {v}"))
        })
        .collect::<Vec<_>>()
        .join("\n");

    let body_sample: String = String::from_utf8_lossy(body)
        .chars()
        .take(MAX_BODY_SAMPLE)
        .collect();

    OobHit {
        received_at: Utc::now(),
        method: method.to_string(),
        path: path_prefix.to_string(),
        source,
        headers_summary,
        body_sample,
    }
}
