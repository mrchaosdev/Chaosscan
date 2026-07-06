use reqwest::header::{HeaderMap, HeaderName};
use url::Url;

use super::{sample, ScanFinding};

pub(super) fn set_http_evidence(
    finding: &mut ScanFinding,
    method: &str,
    url: &Url,
    request_body: Option<&str>,
    status: u16,
    response_headers: &HeaderMap,
    response_body: &str,
) {
    finding.evidence_request = Some(format_probe_request(method, url, request_body));
    finding.evidence_response = Some(format_probe_response(
        status,
        response_headers,
        response_body,
        2000,
    ));
}

pub(super) fn format_probe_request(method: &str, url: &Url, body: Option<&str>) -> String {
    let mut output = format!("{} {}", method.to_uppercase(), url);
    if let Some(body) = body.map(str::trim).filter(|value| !value.is_empty()) {
        output.push_str("\n\n");
        output.push_str(&sample(body, 2000));
    }
    output
}

pub(super) fn format_probe_response(
    status: u16,
    headers: &HeaderMap,
    body: &str,
    max_body_chars: usize,
) -> String {
    let mut output = format!("HTTP {status}");
    let header_summary = evidence_header_summary(headers);
    if !header_summary.is_empty() {
        output.push('\n');
        output.push_str(&header_summary);
    }
    if !body.is_empty() {
        output.push_str("\n\n");
        output.push_str(&sample(body, max_body_chars));
    }
    output
}

/// Intentionally an allowlist, not a blocklist: response headers can carry
/// secrets (Authorization, WWW-Authenticate, custom API-key/session headers
/// the target echoes back), so anything not explicitly named here is simply
/// never captured. Adding a header here requires checking whether it can
/// ever carry a secret and redacting it (as `set-cookie` does below) if so.
fn evidence_header_summary(headers: &HeaderMap) -> String {
    let mut lines = Vec::new();
    for name in [
        "content-type",
        "location",
        "set-cookie",
        "access-control-allow-origin",
        "access-control-allow-credentials",
        "x-rulescan-crlf",
    ] {
        if let Some(value) = header_value(headers, name) {
            let value = if name.eq_ignore_ascii_case("set-cookie") {
                redact_cookie_header(&value)
            } else {
                sample(&value, 220)
            };
            lines.push(format!("{name}: {value}"));
        }
    }
    lines.join("\n")
}

fn redact_cookie_header(value: &str) -> String {
    let Some((name, _)) = value.split_once('=') else {
        return "[set-cookie redacted]".to_string();
    };
    format!("{}=[redacted]", name.trim())
}

pub(super) fn header_value(headers: &HeaderMap, name: &str) -> Option<String> {
    let header = HeaderName::from_bytes(name.as_bytes()).ok()?;
    headers
        .get(header)
        .and_then(|value| value.to_str().ok())
        .map(ToOwned::to_owned)
}

#[cfg(test)]
mod tests {
    use reqwest::header::{HeaderMap, HeaderValue, SET_COOKIE};

    use super::*;

    #[test]
    fn probe_response_redacts_set_cookie_values() {
        let mut headers = HeaderMap::new();
        headers.insert(
            SET_COOKIE,
            HeaderValue::from_static("session=secret; HttpOnly"),
        );

        let output = format_probe_response(200, &headers, "ok", 200);

        assert!(output.contains("set-cookie: session=[redacted]"));
        assert!(!output.contains("secret"));
    }

    #[test]
    fn header_value_reads_case_insensitively() {
        let mut headers = HeaderMap::new();
        headers.insert("content-type", HeaderValue::from_static("text/html"));

        assert_eq!(
            header_value(&headers, "Content-Type"),
            Some("text/html".to_string())
        );
    }

    #[test]
    fn probe_response_never_includes_authorization_or_www_authenticate() {
        // The header summary is an allowlist, so headers that can carry
        // secrets are only exposed if someone explicitly (and wrongly) adds
        // them to the allowlist in evidence_header_summary. This guards
        // against that regression.
        let mut headers = HeaderMap::new();
        headers.insert(
            "authorization",
            HeaderValue::from_static("Bearer super-secret-token"),
        );
        headers.insert(
            "www-authenticate",
            HeaderValue::from_static("Basic realm=\"api\", charset=\"secret-realm-token\""),
        );
        headers.insert("content-type", HeaderValue::from_static("application/json"));

        let output = format_probe_response(200, &headers, "{}", 200);

        assert!(!output.to_lowercase().contains("authorization"));
        assert!(!output.contains("super-secret-token"));
        assert!(!output.contains("secret-realm-token"));
    }

    #[test]
    fn probe_response_redacts_multiple_set_cookie_style_values() {
        for raw in [
            "sid=abc123; Path=/; HttpOnly",
            "auth_token=eyJhbGciOi.secret.sig; Secure",
            "malformed-cookie-no-equals",
        ] {
            let mut headers = HeaderMap::new();
            headers.insert(SET_COOKIE, HeaderValue::from_str(raw).unwrap());
            let output = format_probe_response(200, &headers, "", 200);

            if let Some((name, value)) = raw.split_once('=') {
                assert!(output.contains(&format!("{}=[redacted]", name.trim())));
                assert!(!output.contains(value));
            } else {
                assert!(output.contains("[set-cookie redacted]"));
            }
        }
    }

    #[test]
    fn probe_request_never_includes_headers() {
        // evidence_request only ever receives method/url/body (see
        // format_probe_request's signature) — this test documents that
        // invariant so a future signature change is a deliberate decision,
        // not an accidental way to start leaking custom_headers/login
        // credentials into evidence.
        let url = Url::parse("https://example.test/path?token=leak-if-added").unwrap();
        let output = format_probe_request("GET", &url, Some("body has no header fields"));
        assert!(output.contains("GET https://example.test/path?token=leak-if-added"));
        assert!(!output.to_lowercase().contains("authorization"));
        assert!(!output.to_lowercase().contains("cookie:"));
    }
}
