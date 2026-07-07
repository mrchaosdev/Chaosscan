use std::{
    collections::HashMap,
    sync::{
        atomic::{AtomicUsize, Ordering},
        Mutex,
    },
};

use url::Url;

/// Caps total outbound HTTP requests issued during a scan's crawl/discovery
/// phase: page fetches (including the internal retry-on-429/5xx attempt),
/// robots.txt, sitemap, OpenAPI/Swagger schema probes, and embedded JS asset
/// fetches. Each of those request types already had its own small hardcoded
/// cap, but nothing summed them against a single ceiling tied to the scan's
/// own requested size, so a scan configured for e.g. 20 pages could still
/// generate several times that many actual HTTP requests with no visibility
/// or control. Does not cover the active-checks phase, which is a separate,
/// larger probe surface.
///
/// Both limits are checked on every reservation, so whichever is tighter
/// wins. Because the crawler is same-origin by construction, the per-host
/// limit is normally equivalent to the global limit for the one host being
/// scanned; it exists as a forward-looking guard in case scope ever allows
/// multi-host discovery, and already applies to the handful of requests that
/// can legitimately target another host today (final hop of a same-origin
/// redirect chain that lands off-origin).
pub(super) struct RequestBudget {
    global_limit: usize,
    per_host_limit: usize,
    global_count: AtomicUsize,
    per_host_counts: Mutex<HashMap<String, usize>>,
}

impl RequestBudget {
    pub(super) fn new(global_limit: usize, per_host_limit: usize) -> Self {
        Self {
            global_limit,
            per_host_limit,
            global_count: AtomicUsize::new(0),
            per_host_counts: Mutex::new(HashMap::new()),
        }
    }

    /// Attempts to reserve one request slot for `url`'s host. Returns
    /// `false` (reserving nothing) once either the global or the per-host
    /// ceiling has already been reached.
    pub(super) fn try_reserve(&self, url: &Url) -> bool {
        let host = url.host_str().unwrap_or_default().to_lowercase();

        let mut per_host_counts = self.per_host_counts.lock().unwrap();
        let host_count = per_host_counts.entry(host).or_insert(0);
        if *host_count >= self.per_host_limit {
            return false;
        }

        let previous = self.global_count.fetch_add(1, Ordering::SeqCst);
        if previous >= self.global_limit {
            self.global_count.fetch_sub(1, Ordering::SeqCst);
            return false;
        }

        *host_count += 1;
        true
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn stops_reserving_once_global_limit_reached() {
        let budget = RequestBudget::new(2, 10);
        let url = Url::parse("https://example.com/a").unwrap();
        assert!(budget.try_reserve(&url));
        assert!(budget.try_reserve(&url));
        assert!(!budget.try_reserve(&url));
    }

    #[test]
    fn stops_reserving_once_per_host_limit_reached_even_under_global_headroom() {
        let budget = RequestBudget::new(100, 1);
        let same_host_a = Url::parse("https://example.com/a").unwrap();
        let same_host_b = Url::parse("https://example.com/b").unwrap();
        let other_host = Url::parse("https://other.example.com/a").unwrap();

        assert!(budget.try_reserve(&same_host_a));
        assert!(!budget.try_reserve(&same_host_b));
        assert!(budget.try_reserve(&other_host));
    }

    #[test]
    fn a_rejected_reservation_does_not_consume_global_headroom() {
        let budget = RequestBudget::new(5, 1);
        let host_a = Url::parse("https://a.example.com/").unwrap();
        let host_b = Url::parse("https://b.example.com/").unwrap();

        assert!(budget.try_reserve(&host_a));
        assert!(!budget.try_reserve(&host_a));
        // host_a's rejection must not have burned a global slot.
        assert!(budget.try_reserve(&host_b));
        assert_eq!(budget.global_count.load(Ordering::SeqCst), 2);
    }
}
