use std::sync::Arc;

use axum::http::{header, HeaderValue, Method};
use tower_http::cors::{AllowOrigin, CorsLayer};

use crate::{config::AppConfig, db::Database, rules::RuleSet};

#[derive(Clone)]
pub struct AppState {
    pub(super) config: AppConfig,
    pub(super) rules: Arc<RuleSet>,
    pub(super) db: Option<Database>,
}

impl AppState {
    pub fn new(config: AppConfig, rules: Arc<RuleSet>, db: Option<Database>) -> Self {
        Self { config, rules, db }
    }

    pub(super) fn cors_layer(&self) -> CorsLayer {
        CorsLayer::new()
            .allow_origin(self.allowed_origins())
            .allow_methods([Method::GET, Method::POST, Method::OPTIONS])
            .allow_headers([header::CONTENT_TYPE])
    }

    fn allowed_origins(&self) -> AllowOrigin {
        if self
            .config
            .cors_allowed_origins
            .iter()
            .any(|origin| origin == "*")
        {
            return AllowOrigin::any();
        }

        let origins = self
            .config
            .cors_allowed_origins
            .iter()
            .filter_map(|origin| origin.parse::<HeaderValue>().ok())
            .collect::<Vec<_>>();

        if origins.is_empty() {
            AllowOrigin::any()
        } else {
            AllowOrigin::list(origins)
        }
    }
}
