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
}
