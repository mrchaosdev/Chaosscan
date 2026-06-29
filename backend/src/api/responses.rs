use serde::Serialize;

use crate::{db::ScanQueueStats, scanner::ScanOptions};

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
pub(super) struct HealthResponse {
    pub status: &'static str,
    pub service: &'static str,
    pub version: &'static str,
    pub persistence: &'static str,
    pub queue: &'static str,
    pub database: &'static str,
    pub redis_configured: bool,
    pub rule_count: usize,
    pub queue_stats: Option<ScanQueueStats>,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
pub(super) struct ScanJobResponse {
    pub scan_id: String,
    pub status: String,
    pub target: String,
    pub options: ScanOptions,
}
