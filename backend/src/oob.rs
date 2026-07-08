//! Self-hosted out-of-band (OOB) callback correlation store.
//!
//! Backs blind SSRF / blind XXE / blind command-injection confirmation: a
//! check embeds a unique token in a callback URL inside its payload, the
//! target (if actually vulnerable) makes an HTTP request back to this
//! process at `/oob/cb/{token}` (or fetches `/oob/dtd/{token}` for the
//! external-DTD XXE technique), and a later step in the same scan looks the
//! token up here to decide whether to keep or drop the tentative finding.
//!
//! In-memory only — this is a short-lived correlation buffer scoped to
//! however long a single scan waits for a callback, not an audit log. Local
//! deployments run this inside the `backend` process; when a public domain
//! is later added in front of `backend`, no code here needs to change, only
//! `RULESCAN_OOB_BASE_URL`.

use std::{
    collections::{HashMap, VecDeque},
    sync::{Arc, Mutex},
};

use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};

/// Bounds memory for this process-lifetime store: a target hammering the
/// callback endpoint can't grow one token's history unboundedly, and a
/// long-running deployment accumulating tokens across many scans (some of
/// which are never queried, e.g. a cancelled scan) can't grow the token map
/// unboundedly either.
const MAX_HITS_PER_TOKEN: usize = 20;
const MAX_TOKENS: usize = 5000;

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct OobHit {
    pub received_at: DateTime<Utc>,
    pub method: String,
    pub path: String,
    pub source: String,
    pub headers_summary: String,
    pub body_sample: String,
}

#[derive(Clone, Default)]
pub struct OobStore {
    inner: Arc<Mutex<HashMap<String, VecDeque<OobHit>>>>,
}

impl OobStore {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn record(&self, token: &str, hit: OobHit) {
        let mut guard = self.inner.lock().unwrap_or_else(|poisoned| poisoned.into_inner());
        if !guard.contains_key(token) && guard.len() >= MAX_TOKENS {
            // Not an LRU eviction — just a crude cap. This store is a
            // correlation buffer, not something that needs precise eviction
            // ordering.
            if let Some(oldest_key) = guard.keys().next().cloned() {
                guard.remove(&oldest_key);
            }
        }
        let hits = guard.entry(token.to_string()).or_default();
        hits.push_back(hit);
        while hits.len() > MAX_HITS_PER_TOKEN {
            hits.pop_front();
        }
    }

    pub fn hits_for(&self, tokens: &[String]) -> HashMap<String, Vec<OobHit>> {
        let guard = self.inner.lock().unwrap_or_else(|poisoned| poisoned.into_inner());
        tokens
            .iter()
            .filter_map(|token| {
                guard
                    .get(token)
                    .filter(|hits| !hits.is_empty())
                    .map(|hits| (token.clone(), hits.iter().cloned().collect()))
            })
            .collect()
    }
}

/// Opaque, unguessable correlation token embedded in OOB-capable payloads.
/// Not a secret in the security sense — its only job is to correlate a
/// probe to whatever request the target makes back to us — but
/// unguessability keeps unrelated internet background noise (scanners,
/// crawlers hitting the callback host directly) from colliding with a real
/// probe's token.
pub fn generate_oob_token() -> String {
    uuid::Uuid::new_v4().simple().to_string()
}

#[cfg(test)]
mod tests {
    use super::*;

    fn hit(path: &str) -> OobHit {
        OobHit {
            received_at: Utc::now(),
            method: "GET".to_string(),
            path: path.to_string(),
            source: "127.0.0.1".to_string(),
            headers_summary: String::new(),
            body_sample: String::new(),
        }
    }

    #[test]
    fn records_and_retrieves_hits_by_token() {
        let store = OobStore::new();
        store.record("tok-a", hit("/oob/cb/tok-a"));
        store.record("tok-a", hit("/oob/cb/tok-a"));
        store.record("tok-b", hit("/oob/cb/tok-b"));

        let found = store.hits_for(&["tok-a".to_string(), "tok-c".to_string()]);
        assert_eq!(found.get("tok-a").map(Vec::len), Some(2));
        assert!(!found.contains_key("tok-b"));
        assert!(!found.contains_key("tok-c"));
    }

    #[test]
    fn caps_hits_per_token() {
        let store = OobStore::new();
        for _ in 0..(MAX_HITS_PER_TOKEN + 5) {
            store.record("tok", hit("/oob/cb/tok"));
        }
        let found = store.hits_for(&["tok".to_string()]);
        assert_eq!(found.get("tok").map(Vec::len), Some(MAX_HITS_PER_TOKEN));
    }

    #[test]
    fn generated_tokens_are_unique() {
        let a = generate_oob_token();
        let b = generate_oob_token();
        assert_ne!(a, b);
        assert!(a.chars().all(|c| c.is_ascii_hexdigit()));
    }
}
