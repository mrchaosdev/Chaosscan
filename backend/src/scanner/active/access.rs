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

    'targets: for page in &targets {
        let Ok(init) = client.get(page.clone()).send().await else {
            continue;
        };
        if !init.status().is_success() {
            continue;
        }
        let html = response_text(init, 200_000).await;
        let Some(target) = login_form_action(page, &html) else {
            continue;
        };
        let target = &target;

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
                    "The login form on {page} accepted {REQUEST_COUNT} rapid wrong-password POSTs to {target} with no 429 and no rate-limit headers -- \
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

/// The action URL of the form on `page` that holds a password field, when
/// there is one. Only a real login form is worth brute-force testing; a page
/// that merely answers 200 at a guessed path is not one.
fn login_form_action(page: &Url, html: &str) -> Option<Url> {
    let lower = html.to_lowercase();
    let password_at = ["type=\"password\"", "type='password'", "type=password"]
        .iter()
        .filter_map(|needle| lower.find(needle))
        .min()?;
    let form_at = lower[..password_at].rfind("<form")?;
    let form_tag = &html[form_at..form_at + lower[form_at..].find('>')?];
    let action = form_tag
        .to_lowercase()
        .find("action=")
        .map(|i| &form_tag[i + 7..])
        .map(|rest| {
            let quote = rest.chars().next().filter(|c| *c == '"' || *c == '\'');
            match quote {
                Some(q) => rest[1..].split(q).next().unwrap_or(""),
                None => rest.split(|c: char| c.is_whitespace() || c == '>').next().unwrap_or(""),
            }
        })
        .unwrap_or("");
    let url = if action.is_empty() { page.clone() } else { page.join(action).ok()? };
    same_origin(&url, page).then_some(url)
}

// --- IDOR probe ---

pub(super) async fn check_idor(
    client: &Client,
    anonymous_client: Option<&Client>,
    crawled_urls: &[Url],
    rule: &Rule,
    max_body_bytes: usize,
) -> Vec<ScanFinding> {
    let Some(anonymous_client) = anonymous_client else {
        return Vec::new();
    };
    let id_params = [
        "id", "user_id", "account_id", "customer_id", "order_id", "product_id", "item_id",
        "post_id", "doc_id", "record_id", "uid", "pid", "oid", "aid", "userid", "fileid",
        "message_id",
    ];
    const MAX_PROBES: usize = 30;
    let mut probes_done = 0usize;

    for url in crawled_urls {
        for (label, neighbor) in idor_neighbors(url, &id_params) {
            if probes_done >= MAX_PROBES {
                return Vec::new();
            }
            probes_done += 1;
            let Some(own) = fetch_ok_body(client, url, max_body_bytes).await else {
                break;
            };
            let Some(other) = fetch_ok_body(client, &neighbor, max_body_bytes).await else {
                continue;
            };
            if !body_differs_meaningfully(&own, &other) {
                continue;
            }
            let anonymous = anonymous_client.get(neighbor.clone()).send().await;
            let anonymous_status = anonymous.as_ref().map(|r| r.status().as_u16()).unwrap_or(0);
            let anonymous_body = match anonymous {
                Ok(resp) if resp.status().is_success() => resp.text().await.unwrap_or_default(),
                _ => String::new(),
            };
            if anonymous_status == 200 && !body_differs_meaningfully(&other, &anonymous_body) {
                continue;
            }
            let mut idor = finding(
                rule,
                &neighbor,
                Some(label.clone()),
                "active probe",
                format!(
                    "IDOR: {label}. Without a session this object is refused (HTTP {anonymous_status}), but the scan's session reads it (HTTP 200, {}B) next to its own object at {url}. Confirm the object belongs to another user; the cross-account check proves it with a second account.",
                    other.len()
                ),
            );
            idor.confidence = "medium".to_string();
            idor.evidence_request = Some(format!(
                "Own object: GET {url} (session)\nNeighbor: GET {neighbor} (session)\nNeighbor: GET {neighbor} (no session)"
            ));
            idor.evidence_response = Some(format!(
                "Own -> 200, {}B\nNeighbor with session -> 200, {}B\nNeighbor without session -> {anonymous_status}\n\n{}",
                own.len(),
                other.len(),
                sample(&other, 2000)
            ));
            return vec![idor];
        }
    }
    Vec::new()
}

/// The URLs one id away from each numeric id in `url`: its first numeric path
/// segment and its id-like query parameters.
fn idor_neighbors(url: &Url, id_params: &[&str]) -> Vec<(String, Url)> {
    let plausible = |id: u64| id > 0 && id <= 10_000_000;
    let mut out = Vec::new();
    let segs: Vec<&str> = url.path().split('/').filter(|s| !s.is_empty()).collect();
    if let Some((idx, id)) = segs.iter().enumerate().find_map(|(i, s)| s.parse::<u64>().ok().filter(|id| plausible(*id)).map(|id| (i, id))) {
        for candidate in [id + 1, id - 1].into_iter().filter(|c| *c > 0) {
            let path = segs.iter().enumerate().map(|(i, s)| if i == idx { candidate.to_string() } else { (*s).to_string() }).collect::<Vec<_>>().join("/");
            let mut probe = url.clone();
            probe.set_path(&format!("/{path}"));
            out.push((format!("path id {id} -> {candidate}"), probe));
        }
    }
    let pairs: Vec<(String, String)> = url.query_pairs().map(|(k, v)| (k.into_owned(), v.into_owned())).collect();
    if let Some((key, id)) = pairs.iter().find_map(|(k, v)| {
        let k_lower = k.to_lowercase();
        let id_like = id_params.iter().any(|p| k_lower == *p || k_lower.ends_with(&format!("_{p}")));
        v.parse::<u64>().ok().filter(|id| id_like && plausible(*id)).map(|id| (k.clone(), id))
    }) {
        for candidate in [id + 1, id - 1].into_iter().filter(|c| *c > 0) {
            out.push((format!("{key}={id} -> {key}={candidate}"), build_probe_url(url, &pairs, &key, &candidate.to_string())));
        }
    }
    out
}

async fn fetch_ok_body(client: &Client, url: &Url, max_body_bytes: usize) -> Option<String> {
    let resp = client.get(url.clone()).send().await.ok()?;
    if resp.status().as_u16() != 200 {
        return None;
    }
    let bytes = resp.bytes().await.ok()?;
    let body = String::from_utf8_lossy(&bytes[..bytes.len().min(max_body_bytes)]).to_string();
    (!body.trim().is_empty()).then_some(body)
}

/// Returns true when two response bodies look like genuinely different resources
/// (not the same error/fallback page with trivially different content).
fn body_differs_meaningfully(a: &str, b: &str) -> bool {
    if a == b || b.trim().len() < 2 {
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
        let before = privileged_markers(&get_text(client, endpoint, max_body_bytes).await);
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

            if (200..300).contains(&status) {
                let after = privileged_markers(&get_text(client, endpoint, max_body_bytes).await);
                let gained: Vec<&str> = after.iter().filter(|m| !before.contains(m)).copied().collect();
                if !gained.is_empty() {
                    findings.push(ScanFinding {
                        oob_token: None,
                        id: rule.id.clone(),
                        title: rule.title.clone(),
                        severity: rule.severity.clone(),
                        confidence: "high".to_string(),
                        url: endpoint.clone(),
                        parameter: Some(format!("{method} role,isAdmin,admin")),
                        location: "JSON request body".to_string(),
                        evidence: format!(
                            "Mass assignment: before the {method}, GET {endpoint} showed none of {}; after sending privilege fields it shows {} -- the server stored client-supplied privilege fields.",
                            gained.join(", "),
                            gained.join(", ")
                        ),
                        remediation: rule.remediation.clone(),
                        references: rule.references.clone(),
                        evidence_request: Some(format!("GET {endpoint}\n\n{method} {endpoint}\n\n{payload_str}\n\nGET {endpoint}")),
                        evidence_response: Some(format!("{method} -> HTTP {status}\n\n{}", sample(body_str, 2000))),
                    });
                    return findings;
                }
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

async fn get_text(client: &Client, url: &str, max_body_bytes: usize) -> String {
    let Ok(resp) = client.get(url).send().await else {
        return String::new();
    };
    let Ok(bytes) = resp.bytes().await else {
        return String::new();
    };
    String::from_utf8_lossy(&bytes[..bytes.len().min(max_body_bytes)]).to_string()
}

/// Privilege flags present in a JSON body, ignoring whitespace and case.
fn privileged_markers(body: &str) -> Vec<&'static str> {
    let compact: String = body.chars().filter(|c| !c.is_whitespace()).collect::<String>().to_lowercase();
    ["\"role\":\"admin\"", "\"isadmin\":true", "\"is_admin\":true", "\"admin\":true"]
        .into_iter()
        .filter(|m| compact.contains(m))
        .collect()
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

#[cfg(test)]
mod login_form_tests {
    use super::*;

    #[test]
    fn finds_the_action_of_the_password_form() {
        let page = Url::parse("http://shop.test/signin").unwrap();
        let html = r#"<form action="/search"><input name="q"></form>
<form method="post" action="/session"><input name="user"><input type="password" name="pw"></form>"#;
        assert_eq!(login_form_action(&page, html), Some(Url::parse("http://shop.test/session").unwrap()));
    }

    #[test]
    fn a_page_without_a_password_field_is_not_a_login_form() {
        let page = Url::parse("http://shop.test/login").unwrap();
        assert_eq!(login_form_action(&page, "<h1>Page not found</h1><form action=\"/search\"><input name=\"q\"></form>"), None);
    }

    #[test]
    fn a_form_without_action_posts_to_its_page() {
        let page = Url::parse("http://shop.test/login").unwrap();
        assert_eq!(login_form_action(&page, "<form method=post><input type=password name=p></form>"), Some(page));
    }
}

#[cfg(test)]
mod mass_assignment_tests {
    use super::*;

    #[test]
    fn markers_ignore_spacing_and_case() {
        assert_eq!(privileged_markers(r#"{"Role": "Admin", "name": "a"}"#), vec!["\"role\":\"admin\""]);
        assert!(privileged_markers(r#"{"role":"user","admin_contact":"x"}"#).is_empty());
    }
}
