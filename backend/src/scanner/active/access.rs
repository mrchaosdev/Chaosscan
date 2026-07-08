use super::*;

pub(super) async fn check_rate_limiting(
    client: &Client,
    base_url: &Url,
    crawled_urls: &[Url],
    rule: &Rule,
) -> Vec<ScanFinding> {
    let mut findings = Vec::new();

    let auth_path_keywords = [
        "login", "signin", "auth", "register", "signup", "password", "session", "token", "otp",
        "verify",
    ];
    let probe_paths = [
        "/login",
        "/signin",
        "/auth/login",
        "/api/auth",
        "/api/login",
        "/register",
        "/signup",
        "/api/register",
        "/api/v1/auth",
        "/api/v1/login",
        "/api/v2/login",
        "/forgot-password",
        "/api/password/reset",
        "/api/token",
        "/user/login",
    ];

    let mut seen = HashSet::new();
    let mut targets: Vec<Url> = Vec::new();

    for path in &probe_paths {
        if let Ok(url) = base_url.join(path) {
            if seen.insert(url.to_string()) {
                targets.push(url);
            }
        }
    }
    for url in crawled_urls {
        let path = url.path().to_lowercase();
        if auth_path_keywords.iter().any(|kw| path.contains(kw)) && seen.insert(url.to_string()) {
            targets.push(url.clone());
        }
    }

    'targets: for target in &targets {
        // Quick existence check -- skip 404
        let Ok(init) = client.get(target.clone()).send().await else {
            continue;
        };
        if init.status().as_u16() == 404 {
            continue;
        }

        const REQUEST_COUNT: u32 = 12;
        let mut throttled = false;
        let mut last_status = 0u16;
        let mut last_headers = HeaderMap::new();
        let mut last_body = String::new();
        let mut last_payload = String::new();

        for i in 0..REQUEST_COUNT {
            let payload = format!("username=probe_{i}@rulescan.test&password=wrongpass{i}");
            let Ok(resp) = client
                .post(target.clone())
                .header("Content-Type", "application/x-www-form-urlencoded")
                .body(payload.clone())
                .send()
                .await
            else {
                break;
            };
            let status = resp.status().as_u16();
            let headers = resp.headers().clone();
            let has_rl = headers.contains_key("retry-after")
                || headers.contains_key("x-ratelimit-remaining")
                || headers.contains_key("x-rate-limit-remaining")
                || headers.contains_key("ratelimit-remaining");
            let body = response_text(resp, 1000).await;
            last_status = status;
            last_headers = headers;
            last_body = body;
            last_payload = payload;

            if status == 429 || has_rl {
                throttled = true;
                break;
            }
        }

        if !throttled {
            let mut rl_finding = finding(
                rule,
                target,
                None,
                "active probe",
                format!(
                    "No rate limiting after {REQUEST_COUNT} rapid POST requests -- \
brute-force attacks on this endpoint may be feasible"
                ),
            );
            // Downgrade from the rule's default: absence of an observable 429/rate-limit
            // header is weaker evidence than a confirmed vulnerability (WAF/CDN-level
            // throttling or silent lockouts can't be seen this way).
            rl_finding.confidence = "medium".to_string();
            set_http_evidence(
                &mut rl_finding,
                "POST",
                target,
                Some(&last_payload),
                last_status,
                &last_headers,
                &last_body,
            );
            findings.push(rl_finding);
            break 'targets;
        }
    }

    findings
}

// --- OS Command injection probe ---

pub(super) async fn check_idor(
    client: &Client,
    crawled_urls: &[Url],
    rule: &Rule,
    max_body_bytes: usize,
    has_auth_context: bool,
) -> Vec<ScanFinding> {
    let mut findings = Vec::new();
    // Without an authenticated session, a "different object at id+1/-1" response
    // is just as consistent with ordinary public sequential-ID content (blog
    // posts, product pages) as with a real authorization bypass, so downgrade
    // confidence and say so explicitly rather than reporting it as confirmed.
    let idor_confidence = if has_auth_context { None } else { Some("low") };
    let auth_caveat = if has_auth_context {
        ""
    } else {
        " (no authenticated session was used for this scan, so this may simply be public sequential-ID content rather than an authorization bypass — verify manually)"
    };

    // Param names that are likely to be object identifiers
    let id_params = [
        "id",
        "user_id",
        "account_id",
        "customer_id",
        "order_id",
        "product_id",
        "item_id",
        "post_id",
        "doc_id",
        "record_id",
        "uid",
        "pid",
        "oid",
        "aid",
        "userid",
        "fileid",
        "message_id",
    ];

    // Cap total probes to avoid scan bloat
    let mut probes_done = 0usize;
    const MAX_PROBES: usize = 30;

    'urls: for url in crawled_urls {
        if probes_done >= MAX_PROBES {
            break;
        }

        // --- Path-segment IDOR (/users/123, /orders/456/items) ---
        let path = url.path().to_string();
        let segs: Vec<&str> = path.split('/').filter(|s| !s.is_empty()).collect();

        'segs: for (seg_idx, seg) in segs.iter().enumerate() {
            let Ok(orig_id) = seg.parse::<u64>() else {
                continue;
            };
            // Skip 0 and suspiciously large numbers (timestamps / hashes in decimal)
            if orig_id == 0 || orig_id > 10_000_000 {
                continue;
            }

            // Fetch original response first
            let Ok(orig_resp) = client.get(url.clone()).send().await else {
                continue;
            };
            if orig_resp.status().as_u16() != 200 {
                break 'segs; // if original is not 200, skip this URL
            }
            let Ok(orig_bytes) = orig_resp.bytes().await else {
                continue;
            };
            let orig_body =
                String::from_utf8_lossy(&orig_bytes[..orig_bytes.len().min(max_body_bytes)])
                    .to_string();
            if orig_body.len() < 100 {
                break 'segs; // too small to be meaningful data
            }

            for candidate_id in [orig_id + 1, orig_id.saturating_sub(1)] {
                if candidate_id == 0 || probes_done >= MAX_PROBES {
                    continue;
                }
                probes_done += 1;

                let new_path = segs
                    .iter()
                    .enumerate()
                    .map(|(i, s)| {
                        if i == seg_idx {
                            candidate_id.to_string()
                        } else {
                            (*s).to_string()
                        }
                    })
                    .collect::<Vec<_>>()
                    .join("/");
                let mut probe_url = url.clone();
                probe_url.set_path(&format!("/{new_path}"));

                let Ok(resp) = client.get(probe_url.clone()).send().await else {
                    continue;
                };
                if resp.status().as_u16() != 200 {
                    continue; // 403/404 = access control working
                }
                let Ok(bytes) = resp.bytes().await else {
                    continue;
                };
                let probe_body =
                    String::from_utf8_lossy(&bytes[..bytes.len().min(max_body_bytes)]).to_string();

                if body_differs_meaningfully(&orig_body, &probe_body) {
                    let mut idor_finding = finding(
                        rule,
                        &probe_url,
                        Some(format!("path ID {orig_id} -> {candidate_id}")),
                        "active probe",
                        format!(
                            "IDOR: /{} returned 200 with distinct content (orig {}B, probe {}B) - different object may be accessible without authorization{}",
                            new_path,
                            orig_body.len(),
                            probe_body.len(),
                            auth_caveat
                        ),
                    );
                    if let Some(conf) = idor_confidence {
                        idor_finding.confidence = conf.to_string();
                    }
                    idor_finding.evidence_request = Some(format!(
                        "Original: GET /{}\nProbe: GET {probe_url}",
                        segs.join("/")
                    ));
                    idor_finding.evidence_response = Some(format!(
                        "Original -> 200, {}B\nProbe -> 200, {}B\n\n{}",
                        orig_body.len(),
                        probe_body.len(),
                        sample(&probe_body, 2000)
                    ));
                    findings.push(idor_finding);
                    break 'urls;
                }
            }

            break 'segs; // test only the first numeric segment per URL
        }

        if probes_done >= MAX_PROBES || !findings.is_empty() {
            break;
        }

        // --- Query-param IDOR (?id=123, ?order_id=456) ---
        let pairs: Vec<(String, String)> = url
            .query_pairs()
            .map(|(k, v)| (k.into_owned(), v.into_owned()))
            .collect();

        'params: for (key, val) in &pairs {
            let k_lower = key.to_lowercase();
            if !id_params
                .iter()
                .any(|p| k_lower == *p || k_lower.ends_with(&format!("_{p}")))
            {
                continue;
            }
            let Ok(orig_id) = val.parse::<u64>() else {
                continue;
            };
            if orig_id == 0 || orig_id > 10_000_000 {
                continue;
            }

            let Ok(orig_resp) = client.get(url.clone()).send().await else {
                continue;
            };
            if orig_resp.status().as_u16() != 200 {
                break 'params;
            }
            let Ok(orig_bytes) = orig_resp.bytes().await else {
                continue;
            };
            let orig_body =
                String::from_utf8_lossy(&orig_bytes[..orig_bytes.len().min(max_body_bytes)])
                    .to_string();
            if orig_body.len() < 100 {
                break 'params;
            }

            for candidate_id in [orig_id + 1, orig_id.saturating_sub(1)] {
                if candidate_id == 0 || probes_done >= MAX_PROBES {
                    continue;
                }
                probes_done += 1;

                let candidate_str = candidate_id.to_string();
                let probe_url = build_probe_url(url, &pairs, key, &candidate_str);

                let Ok(resp) = client.get(probe_url.clone()).send().await else {
                    continue;
                };
                if resp.status().as_u16() != 200 {
                    continue;
                }
                let Ok(bytes) = resp.bytes().await else {
                    continue;
                };
                let probe_body =
                    String::from_utf8_lossy(&bytes[..bytes.len().min(max_body_bytes)]).to_string();

                if body_differs_meaningfully(&orig_body, &probe_body) {
                    let mut idor_finding = finding(
                        rule,
                        &probe_url,
                        Some(format!("{key}={val} -> {key}={candidate_id}")),
                        "active probe",
                        format!(
                            "IDOR: {key}={candidate_id} returned 200 with distinct content (orig {}B, probe {}B) - different object accessible without authorization{}",
                            orig_body.len(),
                            probe_body.len(),
                            auth_caveat
                        ),
                    );
                    if let Some(conf) = idor_confidence {
                        idor_finding.confidence = conf.to_string();
                    }
                    idor_finding.evidence_request =
                        Some(format!("Original: GET {url}\nProbe: GET {probe_url}"));
                    idor_finding.evidence_response = Some(format!(
                        "Original -> 200, {}B\nProbe -> 200, {}B\n\n{}",
                        orig_body.len(),
                        probe_body.len(),
                        sample(&probe_body, 2000)
                    ));
                    findings.push(idor_finding);
                    break 'urls;
                }
            }

            break 'params; // test only first matching param per URL
        }
    }

    findings
}

/// Returns true when two response bodies look like genuinely different resources
/// (not the same error/fallback page with trivially different content).
fn body_differs_meaningfully(a: &str, b: &str) -> bool {
    if a == b || b.len() < 100 {
        return false;
    }
    let la = a.len();
    let lb = b.len();
    let larger = la.max(lb);
    let diff = la.abs_diff(lb);
    // Substantial size difference (>8%) OR same size but different first 512 chars
    if diff * 100 / larger > 8 {
        return true;
    }
    // Same-size responses: compare first 512 chars to catch JSON with different field values
    let snippet_a = &a[..a.len().min(512)];
    let snippet_b = &b[..b.len().min(512)];
    snippet_a != snippet_b
}

// --- XXE probe ---

pub(super) async fn check_default_creds(
    client: &Client,
    base_url: &Url,
    rule: &Rule,
    max_body_bytes: usize,
) -> Vec<ScanFinding> {
    let mut findings = Vec::new();

    let admin_paths = [
        "/admin",
        "/admin/login",
        "/administrator",
        "/administrator/login",
        "/wp-login.php",
        "/wp-admin/",
        "/manager/html",
        "/phpmyadmin/",
        "/login",
        "/signin",
        "/auth/login",
        "/user/login",
        "/console",
        "/dashboard",
        "/panel",
    ];
    let credentials: &[(&str, &str, &str, &str)] = &[
        ("username", "admin", "password", "admin"),
        ("username", "admin", "password", "password"),
        ("username", "admin", "password", "123456"),
        ("username", "admin", "password", "admin123"),
        ("username", "admin", "password", ""),
        ("username", "root", "password", "root"),
        ("username", "test", "password", "test"),
        ("username", "guest", "password", "guest"),
        ("email", "admin@admin.com", "password", "admin"),
    ];
    let success_sigs: &[&str] = &[
        "dashboard",
        "logout",
        "sign out",
        "welcome,",
        "admin panel",
        "control panel",
        "management",
        "overview",
    ];
    let fail_sigs: &[&str] = &["invalid", "incorrect", "failed", "wrong", "error", "denied"];

    for path in &admin_paths {
        let mut url = base_url.clone();
        url.set_path(path);
        url.set_query(None);

        let Ok(get_resp) = client.get(url.as_str()).send().await else {
            continue;
        };
        let get_status = get_resp.status().as_u16();
        if get_status == 404 || get_status == 410 {
            continue;
        }

        let get_body = get_resp.text().await.unwrap_or_default();
        let get_lower = get_body.to_lowercase();
        let has_form = get_lower.contains("<form")
            && (get_lower.contains("password") || get_lower.contains("login"));
        if !has_form && get_status != 200 {
            continue;
        }

        for (user_field, user_val, pass_field, pass_val) in credentials {
            let Ok(resp) = client
                .post(url.as_str())
                .form(&[(*user_field, *user_val), (*pass_field, *pass_val)])
                .send()
                .await
            else {
                continue;
            };

            let status = resp.status().as_u16();
            let headers = resp.headers().clone();
            let final_url = resp.url().to_string();
            let body = resp.text().await.unwrap_or_default();
            let cap = body.len().min(max_body_bytes);
            let body_lower = body[..cap].to_lowercase();

            let looks_success = (status == 302 || status == 301)
                && !final_url.contains("login")
                && !final_url.contains("error");
            let body_success = success_sigs.iter().any(|s| body_lower.contains(s))
                && !fail_sigs.iter().any(|s| body_lower.contains(s));

            if looks_success || body_success {
                findings.push(ScanFinding {
                    oob_token: None,
                    id: rule.id.clone(),
                    title: rule.title.clone(),
                    severity: rule.severity.clone(),
                    confidence: "high".to_string(),
                    url: url.to_string(),
                    parameter: Some(format!("{user_field}={user_val}&{pass_field}={pass_val}")),
                    location: path.to_string(),
                    evidence: format!(
                        "Login succeeded with {user_field}='{user_val}' / {pass_field}='{pass_val}' -- HTTP {status}, redirected to '{final_url}'"
                    ),
                    remediation: rule.remediation.clone(),
                    references: rule.references.clone(),
                    evidence_request: Some(format!(
                        "POST {}\n\n{}={}&{}=<redacted>",
                        url, user_field, user_val, pass_field
                    )),
                    evidence_response: Some(format_probe_response(
                        status,
                        &headers,
                        &body[..cap],
                        2000,
                    )),
                });
                return findings;
            }
        }
    }

    findings
}

pub(super) async fn check_verb_tamper(
    client: &Client,
    base_url: &Url,
    _crawled_urls: &[Url],
    rule: &Rule,
) -> Vec<ScanFinding> {
    let mut findings = Vec::new();

    let candidate_paths = [
        "/admin",
        "/admin/",
        "/api/admin",
        "/internal",
        "/private",
        "/manage",
        "/config",
        "/settings",
        "/users",
        "/api/users",
    ];
    // OPTIONS is excluded: frameworks routinely answer CORS preflight OPTIONS
    // requests with 200 ahead of auth middleware, so a bare 200 there doesn't
    // indicate the resource itself is reachable.
    let tamper_methods = ["HEAD", "POST", "PUT", "PATCH", "DELETE", "TRACE"];

    for path in &candidate_paths {
        let mut url = base_url.clone();
        url.set_path(path);
        url.set_query(None);

        let Ok(get_resp) = client.get(url.as_str()).send().await else {
            continue;
        };
        let get_status = get_resp.status().as_u16();
        if get_status != 401 && get_status != 403 {
            continue;
        }

        for method_str in &tamper_methods {
            let Ok(method) = Method::from_bytes(method_str.as_bytes()) else {
                continue;
            };
            let Ok(resp) = client.request(method, url.as_str()).send().await else {
                continue;
            };
            let alt_status = resp.status().as_u16();
            let headers = resp.headers().clone();
            let body = response_text(resp, 2000).await;
            let body_len = body.len();

            // A bare 200 with a trivial/empty body (e.g. a HEAD stub or a
            // no-content handler) is weak evidence the resource is actually
            // reachable; require some real content back.
            if alt_status == 200 && body_len > 20 {
                findings.push(ScanFinding {
                    oob_token: None,
                    id: rule.id.clone(),
                    title: rule.title.clone(),
                    severity: rule.severity.clone(),
                    confidence: "medium".to_string(),
                    url: url.to_string(),
                    parameter: Some((*method_str).to_string()),
                    location: "HTTP method".to_string(),
                    evidence: format!(
                        "Verb tampering: GET->{get_status} (blocked), {method_str}->{alt_status} with {body_len}B body (accessible)"
                    ),
                    remediation: rule.remediation.clone(),
                    references: rule.references.clone(),
                    evidence_request: Some(format_probe_request(method_str, &url, None)),
                    evidence_response: Some(format_probe_response(
                        alt_status,
                        &headers,
                        &body,
                        2000,
                    )),
                });
                return findings;
            }
        }
    }

    findings
}

pub(super) async fn check_path_auth_bypass(
    client: &Client,
    base_url: &Url,
    rule: &Rule,
    max_body_bytes: usize,
) -> Vec<ScanFinding> {
    let mut findings = Vec::new();

    // Build raw origin so we can bypass Url normalization
    let raw_origin = {
        let scheme = base_url.scheme();
        let host = base_url.host_str().unwrap_or("localhost");
        let port = base_url.port().map(|p| format!(":{p}")).unwrap_or_default();
        format!("{scheme}://{host}{port}")
    };

    let protected_paths = [
        "/admin",
        "/admin/dashboard",
        "/admin/users",
        "/admin/config",
        "/admin/settings",
        "/api/admin",
        "/api/users",
        "/api/config",
        "/api/settings",
        "/internal",
        "/private",
        "/manage",
        "/management",
        "/control-panel",
        "/panel",
        "/actuator",
        "/actuator/env",
    ];

    // (suffix, description) -- appended after the protected path
    let bypass_variants: &[(&str, &str)] = &[
        ("//", "double-slash path segment"),
        ("/./", "dot-segment normalization"),
        ("/;/", "semicolon delimiter (Spring/Tomcat)"),
        ("/..;/", "dot-dot semicolon (Tomcat CVE-2021-41773 style)"),
        ("%2f", "URL-encoded trailing slash"),
        ("%252f", "double-encoded slash"),
        (".json", "extension override: .json"),
        (".html", "extension override: .html"),
        ("%20", "trailing space encoding"),
        ("?", "empty query string"),
        ("#", "fragment identifier"),
        ("/..", "parent directory traversal"),
        ("/", "trailing slash added"),
    ];

    for protected_path in &protected_paths {
        // Step 1: confirm the path is blocked (401 or 403)
        let canonical_url = format!("{raw_origin}{protected_path}");
        let Ok(base_resp) = client.get(&canonical_url).send().await else {
            continue;
        };
        let base_status = base_resp.status().as_u16();
        if base_status != 401 && base_status != 403 {
            continue;
        }

        // Step 2: try suffix bypass variants
        for (variant, desc) in bypass_variants {
            let bypass_url = format!("{raw_origin}{protected_path}{variant}");
            let Ok(resp) = client.get(&bypass_url).send().await else {
                continue;
            };
            let status = resp.status().as_u16();
            if status != 200 {
                continue;
            }
            let headers = resp.headers().clone();
            let body = resp.text().await.unwrap_or_default();
            let cap = body.len().min(max_body_bytes);
            let snippet = &body[..cap];
            // Ignore tiny responses or obvious error pages
            if snippet.len() < 100 || snippet.to_lowercase().contains("not found") {
                continue;
            }

            findings.push(ScanFinding {
                oob_token: None,
                id: rule.id.clone(),
                title: rule.title.clone(),
                severity: rule.severity.clone(),
                confidence: "high".to_string(),
                url: bypass_url.clone(),
                parameter: Some((*desc).to_string()),
                location: format!("{protected_path} -- {protected_path}{variant}"),
                evidence: format!(
                    "Auth bypass ({desc}): {protected_path} -- {base_status} (blocked), {protected_path}{variant} -- 200 ({} bytes)",
                    snippet.len()
                ),
                remediation: rule.remediation.clone(),
                references: rule.references.clone(),
                evidence_request: Some(format!("Control: GET {canonical_url}\nProbe: GET {bypass_url}")),
                evidence_response: Some(format_probe_response(status, &headers, snippet, 2000)),
            });
            return findings;
        }

        // Step 3: case-sensitivity bypass (uppercase path)
        let upper_path = protected_path.to_uppercase();
        let upper_url = format!("{raw_origin}{upper_path}");
        if let Ok(resp) = client.get(&upper_url).send().await {
            let status = resp.status().as_u16();
            if status == 200 {
                let headers = resp.headers().clone();
                let body = resp.text().await.unwrap_or_default();
                let cap = body.len().min(max_body_bytes);
                let snippet = &body[..cap];
                if snippet.len() > 100 {
                    findings.push(ScanFinding {
                        oob_token: None,
                        id: rule.id.clone(),
                        title: rule.title.clone(),
                        severity: rule.severity.clone(),
                        confidence: "high".to_string(),
                        url: upper_url.clone(),
                        parameter: Some("case-insensitive path".to_string()),
                        location: format!("{protected_path} vs {upper_path}"),
                        evidence: format!(
                            "Case-sensitivity bypass: {protected_path} -- {base_status} (blocked), {upper_path} -- 200"
                        ),
                        remediation: rule.remediation.clone(),
                        references: rule.references.clone(),
                        evidence_request: Some(format!("Control: GET {canonical_url}\nProbe: GET {upper_url}")),
                        evidence_response: Some(format_probe_response(status, &headers, snippet, 2000)),
                    });
                    return findings;
                }
            }
        }
    }

    findings
}

// --- Mass Assignment Probe ---

pub(super) async fn check_mass_assignment(
    client: &Client,
    base_url: &Url,
    crawled_urls: &[Url],
    form_actions: &[Url],
    rule: &Rule,
    max_body_bytes: usize,
) -> Vec<ScanFinding> {
    let mut findings = Vec::new();

    // Marker that should NOT appear in legitimate responses
    let marker = "rulescan_masstest_marker";

    // JSON payload with privilege escalation fields
    let priv_payload = serde_json::json!({
        "role": "admin",
        "roles": ["admin"],
        "isAdmin": true,
        "is_admin": true,
        "admin": true,
        "role_check": marker,
        "permissions": ["*"],
        "privileged": true,
        "group": "admins",
        "access_level": 9999,
        "user_type": "admin",
        "account_type": "superuser",
    });

    // Well-known profile / user-update endpoints
    let profile_paths = [
        "/api/users/me",
        "/api/user",
        "/api/profile",
        "/api/me",
        "/api/account",
        "/api/self",
        "/user/profile",
        "/profile",
        "/account",
        "/api/v1/users/me",
        "/api/v2/users/me",
    ];

    let mut endpoints: Vec<String> = Vec::new();
    // From crawled URLs -- API paths
    for url in crawled_urls {
        let p = url.path().to_lowercase();
        if p.starts_with("/api/")
            || p.contains("profile")
            || p.contains("account")
            || p.contains("user")
            || p.contains("setting")
        {
            endpoints.push(url.to_string());
        }
    }
    // Form actions (POST endpoints)
    for url in form_actions {
        endpoints.push(url.to_string());
    }
    // Known paths
    for path in &profile_paths {
        let mut url = base_url.clone();
        url.set_path(path);
        url.set_query(None);
        endpoints.push(url.to_string());
    }
    endpoints.dedup();
    endpoints.truncate(15);

    let payload_str = priv_payload.to_string();

    for endpoint in &endpoints {
        for method in &[Method::PUT, Method::PATCH, Method::POST] {
            let Ok(resp) = client
                .request(method.clone(), endpoint.as_str())
                .header("content-type", "application/json")
                .body(payload_str.clone())
                .send()
                .await
            else {
                continue;
            };

            let status = resp.status().as_u16();
            // Skip hard-fail responses
            if status == 404 || status == 405 || status == 415 {
                continue;
            }

            let body = resp.text().await.unwrap_or_default();
            let cap = body.len().min(max_body_bytes);
            let body_str = &body[..cap];
            let body_lower = body_str.to_lowercase();

            // Marker reflected -> server accepted our injected fields, but an
            // echo alone does not prove persistence (some APIs echo the request
            // body back as confirmation without applying extra fields), so
            // confirm with a follow-up GET before treating this as high confidence.
            if body_str.contains(marker) {
                let mut confirmed_persisted = false;
                if let Ok(follow_resp) = client.get(endpoint.as_str()).send().await {
                    if let Ok(follow_bytes) = follow_resp.bytes().await {
                        let follow_body = String::from_utf8_lossy(
                            &follow_bytes[..follow_bytes.len().min(max_body_bytes)],
                        )
                        .to_lowercase();
                        confirmed_persisted = follow_body.contains("\"role\":\"admin\"")
                            || follow_body.contains("\"isadmin\":true")
                            || follow_body.contains("\"is_admin\":true")
                            || follow_body.contains("\"admin\":true");
                    }
                }
                let (confidence, evidence) = if confirmed_persisted {
                    (
                        "high",
                        format!(
                            "Mass assignment: marker field 'role_check={marker}' reflected in response and admin role confirmed persisted via follow-up GET (HTTP {status})"
                        ),
                    )
                } else {
                    (
                        "medium",
                        format!(
                            "Mass assignment: marker field 'role_check={marker}' echoed back in response (HTTP {status}), but a follow-up GET did not confirm the privilege fields were actually persisted - verify manually before treating as confirmed"
                        ),
                    )
                };
                findings.push(ScanFinding {
                    oob_token: None,
                    id: rule.id.clone(),
                    title: rule.title.clone(),
                    severity: rule.severity.clone(),
                    confidence: confidence.to_string(),
                    url: endpoint.clone(),
                    parameter: Some(format!("{method} /role,isAdmin,admin")),
                    location: "JSON request body".to_string(),
                    evidence,
                    remediation: rule.remediation.clone(),
                    references: rule.references.clone(),
                    evidence_request: Some(format!("{method} {endpoint}\n\n{payload_str}")),
                    evidence_response: Some(format!("HTTP {status}\n\n{}", sample(body_str, 2000))),
                });
                return findings;
            }

            // Admin role reflected back in 200 response
            if status == 200
                && (body_lower.contains("\"role\":\"admin\"")
                    || body_lower.contains("\"isadmin\":true")
                    || body_lower.contains("\"is_admin\":true")
                    || body_lower.contains("\"admin\":true"))
            {
                findings.push(ScanFinding {
                    oob_token: None,
                    id: rule.id.clone(),
                    title: rule.title.clone(),
                    severity: rule.severity.clone(),
                    confidence: "medium".to_string(),
                    url: endpoint.clone(),
                    parameter: Some(format!("{method} /role,isAdmin")),
                    location: "JSON response body".to_string(),
                    evidence: format!(
                        "Possible mass assignment: {method} with admin role fields -- HTTP {status}, response contains privileged role indicator: {}",
                        sample(body_str, 150)
                    ),
                    remediation: rule.remediation.clone(),
                    references: rule.references.clone(),
                    evidence_request: Some(format!("{method} {endpoint}\n\n{payload_str}")),
                    evidence_response: Some(format!(
                        "HTTP {status}\n\n{}",
                        sample(body_str, 2000)
                    )),
                });
                return findings;
            }

            // Status escalation: previously 403, now 200 with role payload
            if status == 200 {
                // Check if the same endpoint returns 403/401 without the privilege payload
                let Ok(check_resp) = client
                    .request(method.clone(), endpoint.as_str())
                    .header("content-type", "application/json")
                    .body("{}")
                    .send()
                    .await
                else {
                    continue;
                };
                let check_status = check_resp.status().as_u16();
                if check_status == 403 || check_status == 401 {
                    findings.push(ScanFinding {
                        oob_token: None,
                        id: rule.id.clone(),
                        title: rule.title.clone(),
                        severity: rule.severity.clone(),
                        confidence: "medium".to_string(),
                        url: endpoint.clone(),
                        parameter: Some(format!("{method} /role,isAdmin,permissions")),
                        location: "HTTP status differential".to_string(),
                        evidence: format!(
                            "Mass assignment auth bypass: empty body -- {check_status}, body with privilege fields (role=admin,isAdmin=true) -- {status}"
                        ),
                        remediation: rule.remediation.clone(),
                        references: rule.references.clone(),
                        evidence_request: Some(format!(
                            "Control: {method} {endpoint}\n{{}}\n\nPayload: {method} {endpoint}\n\n{payload_str}"
                        )),
                        evidence_response: Some(format!(
                            "Control -> HTTP {check_status}\nPayload -> HTTP {status}\n\n{}",
                            sample(body_str, 2000)
                        )),
                    });
                    return findings;
                }
            }
        }
    }

    findings
}

/// Tests horizontal privilege escalation directly, rather than heuristically:
/// whatever the primary (first-configured) account can reach is re-requested
/// with a second, independently authenticated account's session. If the
/// second account also gets a real (non-denied) response, that's a confirmed
/// cross-account access-control violation, not a guess — much stronger
/// evidence than the id+1/-1 heuristic in `check_idor`, since it's a real
/// second identity rather than an assumed adjacent object.
pub(super) async fn check_cross_account_access(
    primary_client: &Client,
    secondary_client: &Client,
    crawled_urls: &[Url],
    rule: &Rule,
    max_body_bytes: usize,
) -> Vec<ScanFinding> {
    let mut findings = Vec::new();
    let mut probed: HashSet<String> = HashSet::new();
    let mut probes_done = 0usize;
    const MAX_PROBES: usize = 25;

    for url in crawled_urls {
        if probes_done >= MAX_PROBES {
            break;
        }
        if !url_looks_like_object_reference(url) {
            continue;
        }
        let dedupe_key = format!("{}?{}", url.path(), url.query().unwrap_or(""));
        if !probed.insert(dedupe_key) {
            continue;
        }
        probes_done += 1;

        // Baseline: confirm the primary account can actually reach this
        // resource right now (not stale crawl data).
        let Ok(primary_resp) = primary_client.get(url.clone()).send().await else {
            continue;
        };
        if primary_resp.status().as_u16() != 200 {
            continue;
        }
        let Ok(primary_bytes) = primary_resp.bytes().await else {
            continue;
        };
        if primary_bytes.len() < 100 {
            continue; // too small to be meaningful account-scoped data
        }

        let Ok(secondary_resp) = secondary_client.get(url.clone()).send().await else {
            continue;
        };
        let secondary_status = secondary_resp.status().as_u16();
        let secondary_headers = secondary_resp.headers().clone();
        let secondary_body = response_text(secondary_resp, max_body_bytes).await;

        if secondary_status != 200
            || secondary_body.len() < 100
            || looks_like_access_denied(&secondary_body)
        {
            continue;
        }

        let mut cross_finding = finding(
            rule,
            url,
            None,
            "active probe",
            format!(
                "A second, independently authenticated account could access {url} \
(HTTP {secondary_status}, {} bytes) — expected this resource to be scoped to the first account only.",
                secondary_body.len()
            ),
        );
        set_http_evidence(
            &mut cross_finding,
            "GET",
            url,
            None,
            secondary_status,
            &secondary_headers,
            &secondary_body,
        );
        findings.push(cross_finding);
    }

    findings
}

fn url_looks_like_object_reference(url: &Url) -> bool {
    let path_has_id = url.path().split('/').filter(|s| !s.is_empty()).any(|seg| {
        seg.parse::<u64>()
            .map(|n| n > 0 && n < 10_000_000)
            .unwrap_or(false)
            || looks_like_uuid(seg)
    });
    if path_has_id {
        return true;
    }

    let id_params = [
        "id",
        "user_id",
        "account_id",
        "customer_id",
        "order_id",
        "product_id",
        "item_id",
        "post_id",
        "doc_id",
        "record_id",
        "uid",
        "pid",
        "oid",
        "aid",
    ];
    url.query_pairs()
        .any(|(key, _)| id_params.contains(&key.to_lowercase().as_str()))
}

fn looks_like_uuid(value: &str) -> bool {
    value.len() == 36
        && value.chars().enumerate().all(|(i, c)| {
            if matches!(i, 8 | 13 | 18 | 23) {
                c == '-'
            } else {
                c.is_ascii_hexdigit()
            }
        })
}

fn looks_like_access_denied(body: &str) -> bool {
    let lower = body.to_lowercase();
    lower.contains("access denied")
        || lower.contains("access is denied")
        || lower.contains("forbidden")
        || lower.contains("unauthorized")
        || lower.contains("permission denied")
        || (lower.contains("login") && lower.contains("password") && lower.contains("<form"))
}

#[cfg(test)]
mod cross_account_tests {
    use super::*;

    #[test]
    fn numeric_path_segment_looks_like_object_reference() {
        let url = Url::parse("https://example.test/orders/482").unwrap();
        assert!(url_looks_like_object_reference(&url));
    }

    #[test]
    fn uuid_path_segment_looks_like_object_reference() {
        let url = Url::parse("https://example.test/orders/550e8400-e29b-41d4-a716-446655440000")
            .unwrap();
        assert!(url_looks_like_object_reference(&url));
    }

    #[test]
    fn known_id_query_param_looks_like_object_reference() {
        let url = Url::parse("https://example.test/api/invoice?user_id=42").unwrap();
        assert!(url_looks_like_object_reference(&url));
    }

    #[test]
    fn plain_page_does_not_look_like_object_reference() {
        let url = Url::parse("https://example.test/about-us").unwrap();
        assert!(!url_looks_like_object_reference(&url));
    }

    #[test]
    fn zero_and_oversized_ids_are_not_object_references() {
        let zero = Url::parse("https://example.test/items/0").unwrap();
        assert!(!url_looks_like_object_reference(&zero));
        let huge = Url::parse("https://example.test/items/17182736450").unwrap();
        assert!(!url_looks_like_object_reference(&huge));
    }

    #[test]
    fn detects_access_denied_style_bodies() {
        assert!(looks_like_access_denied("403 Forbidden: you do not have access"));
        assert!(looks_like_access_denied("Access Denied"));
        assert!(looks_like_access_denied(
            "<form>Please login</form> username password required"
        ));
    }

    #[test]
    fn does_not_flag_ordinary_account_page() {
        assert!(!looks_like_access_denied(
            "<h1>Order #482</h1><p>Shipped to 123 Main St</p>"
        ));
    }
}
