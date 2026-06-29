use axum::{
    extract::{Request, State},
    http::StatusCode,
    middleware::Next,
    response::{IntoResponse, Response},
};

use super::state::AppState;

pub async fn require_internal_token(
    State(state): State<AppState>,
    request: Request,
    next: Next,
) -> Response {
    let Some(expected) = &state.config.internal_token else {
        // No token configured — allow all (dev mode)
        return next.run(request).await;
    };

    let provided = request
        .headers()
        .get("x-rulescan-internal-token")
        .and_then(|v| v.to_str().ok())
        .unwrap_or("");

    if provided != expected.as_str() {
        return (StatusCode::UNAUTHORIZED, "Unauthorized").into_response();
    }

    next.run(request).await
}
