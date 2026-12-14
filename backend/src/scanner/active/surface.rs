use super::*;

pub(super) async fn check_well_known_exposures(
    client: &Client,
    base_url: &Url,
    rule: &Rule,
    max_body_bytes: usize,
    baseline: Option<&ResponseBaseline>,
) -> Vec<ScanFinding> {
    let mut findings = Vec::new();
    let paths = rule
        .params
        .get("paths")
        .and_then(|value| value.as_array())
        .into_iter()
        .flatten()
        .filter_map(|value| value.as_str());

    for path in paths {
        let Ok(url) = base_url.join(path) else {
            continue;
        };
        let Ok(response) = client.get(url.clone()).send().await else {
            continue;
        };
        let status = response.status();
        let headers = response.headers().clone();
        let Ok(bytes) = response.bytes().await else {
            continue;
        };
        let body = String::from_utf8_lossy(&bytes[..bytes.len().min(max_body_bytes)]).to_string();

        // Many SPAs (Next.js, React/Vue Router, etc.) return 200 with the
        // same catch-all HTML shell for any path -- skip anything that looks
        // like that shell rather than a genuinely distinct file/response.
        // See `ResponseBaseline`'s doc comment for the real-world case that
        // motivated this.
        let content_type = header_value(&headers, "content-type").unwrap_or_default();
        let is_fallback_page = baseline
            .map(|b| looks_like_baseline_response(status.as_u16(), &content_type, &body, b))
            .unwrap_or(false);

        if status.is_success() && !is_fallback_page && exposure_signal(path, &body, &headers) {
            let mut exposure = finding(
                rule,
                &url,
                Some(path.to_string()),
                "active probe",
                format!(
                    "GET {path} returned {} and matched sensitive-file signatures.",
                    status.as_u16()
                ),
            );
            set_http_evidence(
                &mut exposure,
                "GET",
                &url,
                None,
                status.as_u16(),
                &headers,
                &body,
            );
            findings.push(exposure);
        }
    }

    findings
}

pub(super) async fn check_robots(
    client: &Client,
    base_url: &Url,
    rule: &Rule,
    max_body_bytes: usize,
) -> Option<ScanFinding> {
    let url = base_url.join("/robots.txt").ok()?;
    let response = client.get(url.clone()).send().await.ok()?;
    let status = response.status().as_u16();
    let headers = response.headers().clone();
    if !response.status().is_success() {
        return None;
    }

    let bytes = response.bytes().await.ok()?;
    let body_str = String::from_utf8_lossy(&bytes[..bytes.len().min(max_body_bytes)]).to_string();
    let body = body_str.to_lowercase();
    let sensitive = [
        "/admin", "/backup", "/config", "/private", "/.git", "/db", "/sql",
    ];
    let matched = sensitive.iter().find(|needle| body.contains(*needle))?;

    let mut robots_finding = finding(
        rule,
        &url,
        Some((*matched).to_string()),
        "active probe",
        format!("robots.txt references a potentially sensitive path containing {matched}."),
    );
    set_http_evidence(
        &mut robots_finding,
        "GET",
        &url,
        None,
        status,
        &headers,
        &body_str,
    );
    Some(robots_finding)
}

pub(super) async fn check_security_txt(
    client: &Client,
    base_url: &Url,
    rule: &Rule,
    max_body_bytes: usize,
) -> Option<ScanFinding> {
    let url = base_url.join("/.well-known/security.txt").ok()?;
    let response = client.get(url.clone()).send().await.ok()?;
    let status = response.status().as_u16();
    let headers = response.headers().clone();
    let mut body = String::new();
    if response.status().is_success() {
        let bytes = response.bytes().await.ok()?;
        body = String::from_utf8_lossy(&bytes[..bytes.len().min(max_body_bytes)]).to_string();
        if body.to_lowercase().contains("contact:") {
            return None;
        }
    }

    let mut security_txt_finding = finding(
        rule,
        &url,
        Some("/.well-known/security.txt".to_string()),
        "active probe",
        "No valid security.txt contact metadata was detected.".to_string(),
    );
    set_http_evidence(
        &mut security_txt_finding,
        "GET",
        &url,
        None,
        status,
        &headers,
        &body,
    );
    Some(security_txt_finding)
}

pub(super) async fn check_http_methods(
    client: &Client,
    base_url: &Url,
    rule: &Rule,
) -> Vec<ScanFinding> {
    let mut findings = Vec::new();

    let canary = format!("rs-trace-{}", &uuid::Uuid::new_v4().simple().to_string()[..12]);
    if let Ok(response) = client
        .request(
            Method::from_bytes(b"TRACE").expect("TRACE is a valid method"),
            base_url.clone(),
        )
        .header("X-Rulescan-Trace", &canary)
        .send()
        .await
    {
        let status = response.status().as_u16();
        let headers = response.headers().clone();
        let body = response_text(response, 8000).await;
        if status == 200 && body.contains(&canary) {
            let mut xst = finding(
                rule,
                base_url,
                Some("TRACE".to_string()),
                "active probe",
                format!(
                    "TRACE {base_url} echoed the request back, including the X-Rulescan-Trace header value '{canary}' -- Cross-Site Tracing (XST) can read headers such as cookies and Authorization."
                ),
            );
            set_http_evidence(&mut xst, "TRACE", base_url, None, status, &headers, &body);
            findings.push(xst);
        }
    }

    if let Ok(response) = client
        .request(Method::OPTIONS, base_url.clone())
        .send()
        .await
    {
        let status = response.status().as_u16();
        let headers = response.headers().clone();
        if let Some(allow) = header_value(&headers, "allow") {
            let upper = allow.to_uppercase();
            let dangerous: Vec<&str> = ["PUT", "DELETE", "CONNECT"]
                .iter()
                .copied()
                .filter(|m| upper.contains(m))
                .collect();
            if !dangerous.is_empty() {
                let body = response_text(response, 2000).await;
                findings.push(finding(
                    rule,
                    base_url,
                    Some("Allow".to_string()),
                    "active probe",
                    format!(
                        "OPTIONS returned Allow: {allow} -- dangerous methods present: {}.",
                        dangerous.join(", ")
                    ),
                ));
                if let Some(finding) = findings.last_mut() {
                    set_http_evidence(finding, "OPTIONS", base_url, None, status, &headers, &body);
                }
            }
        }
    }

    findings
}

pub(super) async fn check_cors_reflect(
    client: &Client,
    base_url: &Url,
    crawled_urls: &[Url],
    rule: &Rule,
) -> Option<ScanFinding> {
    let probe_origin = "https://evil.rulescan-probe.invalid";
    for url in std::iter::once(base_url).chain(crawled_urls.iter().filter(|u| *u != base_url)).take(20) {
        let Ok(response) = client.get(url.clone()).header("Origin", probe_origin).send().await else {
            continue;
        };
        let status = response.status().as_u16();
        let headers = response.headers().clone();
        let reflected = header_value(&headers, "access-control-allow-origin")
            .is_some_and(|acao| acao.trim().eq_ignore_ascii_case(probe_origin));
        if !reflected {
            continue;
        }
        let with_creds = header_value(&headers, "access-control-allow-credentials")
            .is_some_and(|v| v.trim().eq_ignore_ascii_case("true"));
        let body = response_text(response, 2000).await;
        let mut cors_finding = finding(
            rule,
            url,
            None,
            "active probe",
            if with_creds {
                format!("{url} reflects any Origin ({probe_origin}) in Access-Control-Allow-Origin with Access-Control-Allow-Credentials: true, so any website can read this response with the victim's cookies.")
            } else {
                format!("{url} reflects any Origin ({probe_origin}) in Access-Control-Allow-Origin, but without credentials, so other sites can read only what an anonymous visitor could.")
            },
        );
        if !with_creds {
            cors_finding.severity = "low".to_string();
        }
        cors_finding.evidence_request = Some(format!("GET {url}\nOrigin: {probe_origin}"));
        cors_finding.evidence_response = Some(format_probe_response(status, &headers, &body, 2000));
        return Some(cors_finding);
    }
    None
}

// --- Reflected XSS probe ---

fn exposure_signal(path: &str, body: &str, headers: &HeaderMap) -> bool {
    let lower_path = path.to_lowercase();
    let lower_body = body.to_lowercase();
    let content_type = header_value(headers, "content-type")
        .unwrap_or_default()
        .to_lowercase();

    // VCS artifacts
    if lower_path.contains("/.git/") {
        return lower_body.contains("[core]")
            || lower_body.contains("repositoryformatversion")
            || lower_body.starts_with("ref: ");
    }
    if lower_path.contains("/.svn/") {
        return lower_body.contains("svn") || lower_body.contains("<?xml");
    }
    if lower_path.contains("/.hg/") || lower_path.contains("/.bzr/") || lower_path.contains("/cvs/")
    {
        return !body.is_empty();
    }

    // Environment / secrets: require key=value evidence
    if lower_path.ends_with("/.env")
        || lower_path.contains("/.env.")
        || (lower_path.ends_with(".env") && !lower_path.ends_with("noenv"))
    {
        return [
            "app_key=",
            "database_url=",
            "db_password=",
            "db_pass=",
            "aws_secret",
            "secret_key=",
            "password=",
            "token=",
            "api_key=",
            "private_key=",
            "client_secret=",
            "auth_token=",
            "mysql://",
            "postgresql://",
        ]
        .iter()
        .any(|s| lower_body.contains(s));
    }

    // PHP config files
    if lower_path.ends_with("wp-config.php")
        || lower_path.ends_with("config.php")
        || lower_path.ends_with("configuration.php")
        || lower_path.ends_with("settings.php")
    {
        return lower_body.contains("define(")
            || lower_body.contains("db_password")
            || lower_body.contains("$password");
    }

    // YAML / Properties config
    if lower_path.ends_with(".yml")
        || lower_path.ends_with(".yaml")
        || lower_path.ends_with(".properties")
    {
        return lower_body.contains("password")
            || lower_body.contains("secret")
            || lower_body.contains("datasource")
            || lower_body.contains("database");
    }

    // Python settings
    if lower_path.ends_with("settings.py") || lower_path.ends_with("local_settings.py") {
        return lower_body.contains("databases") || lower_body.contains("secret_key");
    }

    // phpinfo and debug pages
    if lower_path.ends_with("phpinfo.php")
        || lower_path.ends_with("info.php")
        || lower_path.ends_with("test.php")
    {
        return lower_body.contains("php version") || lower_body.contains("phpinfo()");
    }

    // SQL dumps
    if lower_path.ends_with(".sql")
        || lower_path.ends_with(".sql.gz")
        || lower_path.ends_with(".dump")
    {
        return lower_body.contains("create table")
            || lower_body.contains("insert into")
            || lower_body.contains("drop table")
            || content_type.contains("text/plain")
            || content_type.contains("application/sql");
    }

    // Archive / backup files -- binary signatures
    if lower_path.ends_with(".zip")
        || lower_path.ends_with(".tar")
        || lower_path.ends_with(".tar.gz")
        || lower_path.ends_with(".tgz")
    {
        let is_gzip = bytes_prefix_match(body, &[0x1f, 0x8b]);
        return body.starts_with("PK")
            || is_gzip
            || content_type.contains("zip")
            || content_type.contains("gzip")
            || content_type.contains("x-tar")
            || content_type.contains("octet-stream");
    }

    // Backup source files
    if lower_path.ends_with(".bak")
        || lower_path.ends_with(".old")
        || lower_path.ends_with(".orig")
        || lower_path.ends_with(".backup")
    {
        return lower_body.contains("<?php")
            || lower_body.contains("password")
            || lower_body.contains("database")
            || content_type.contains("text");
    }

    // Log files
    if lower_path.ends_with(".log") || lower_path.contains("/logs/") || lower_path.contains("/log/")
    {
        return body.len() > 50
            && (lower_body.contains("error")
                || lower_body.contains("exception")
                || lower_body.contains("warning")
                || lower_body.contains("[2024")
                || lower_body.contains("[2025")
                || lower_body.contains("[2026"));
    }

    // Private keys and certificates
    if lower_path.ends_with(".key")
        || lower_path.ends_with(".pem")
        || lower_path.ends_with(".ppk")
        || lower_path.ends_with("id_rsa")
        || lower_path.ends_with("id_ecdsa")
        || lower_path.ends_with("id_ed25519")
        || lower_path.ends_with("id_dsa")
    {
        return lower_body.contains("-----begin");
    }

    // Package manifests -- any JSON with name+version
    if lower_path.ends_with("package.json") || lower_path.ends_with("composer.json") {
        return lower_body.contains("\"name\"") && lower_body.contains("\"version\"");
    }
    if lower_path.ends_with("yarn.lock")
        || lower_path.ends_with("package-lock.json")
        || lower_path.ends_with("composer.lock")
    {
        return lower_body.contains("version") && lower_body.len() > 200;
    }

    // .htpasswd -- colon-separated lines
    if lower_path.ends_with(".htpasswd") {
        return body.lines().any(|l| l.len() > 10 && l.contains(':'));
    }
    // .htaccess
    if lower_path.ends_with(".htaccess") {
        return lower_body.contains("rewriterule")
            || lower_body.contains("deny from")
            || lower_body.contains("allow from")
            || lower_body.contains("authtype");
    }
    // web.config
    if lower_path.ends_with("web.config") {
        return lower_body.contains("<configuration") || lower_body.contains("<system.web");
    }

    // Spring Actuator endpoints
    if lower_path.contains("/actuator") {
        return content_type.contains("application/json")
            || lower_body.starts_with('{')
            || lower_body.starts_with('[');
    }

    // Swagger / OpenAPI
    if lower_path.contains("swagger")
        || lower_path.contains("api-docs")
        || lower_path.contains("openapi")
    {
        return lower_body.contains("swagger")
            || lower_body.contains("openapi")
            || lower_body.contains("\"paths\"");
    }

    // phpMyAdmin / Adminer
    if lower_path.contains("phpmyadmin")
        || lower_path.contains("/pma")
        || lower_path.contains("adminer")
    {
        return lower_body.contains("phpmyadmin")
            || lower_body.contains("adminer")
            || (lower_body.contains("login") && lower_body.contains("password"));
    }

    // CI/CD config files
    if lower_path.ends_with(".travis.yml")
        || lower_path.ends_with("jenkinsfile")
        || lower_path.ends_with(".gitlab-ci.yml")
    {
        return body.len() > 20;
    }

    // Dockerfile / compose
    if lower_path.ends_with("dockerfile")
        || lower_path.ends_with("docker-compose.yml")
        || lower_path.ends_with("docker-compose.yaml")
    {
        return lower_body.contains("from ") || lower_body.contains("services:");
    }

    // .npmrc / .pypirc with auth
    if lower_path.ends_with(".npmrc") || lower_path.ends_with(".pypirc") {
        return lower_body.contains("//registry")
            || lower_body.contains("authtoken")
            || lower_body.contains("password");
    }

    // elmah.axd / trace.axd -- ASP.NET diagnostic
    if lower_path.ends_with("elmah.axd") || lower_path.ends_with("trace.axd") {
        return lower_body.contains("error log")
            || lower_body.contains("application trace")
            || lower_body.contains("<html");
    }

    // WEB-INF
    if lower_path.contains("/web-inf/") || lower_path.contains("/meta-inf/") {
        return lower_body.contains("<?xml") || lower_body.len() > 50;
    }

    // .DS_Store binary
    if lower_path.ends_with(".ds_store") {
        return body.len() > 50;
    }

    // Generic JSON status/info endpoints (Express, Spring Boot, Fastify, etc.)
    if matches!(
        lower_path.as_str(),
        "/status" | "/metrics" | "/env" | "/info" | "/monitoring"
    ) {
        return content_type.contains("application/json")
            || lower_body.starts_with('{')
            || lower_body.starts_with('[')
            || lower_body.contains("# help ")    // Prometheus text format
            || lower_body.contains("# type ");
    }

    // Apache server-status
    if lower_path == "/server-status" {
        return lower_body.contains("apache") || lower_body.contains("server version");
    }

    // Nginx stub_status
    if lower_path == "/nginx_status" {
        return lower_body.contains("active connections");
    }

    // Flash / Silverlight cross-domain policy files
    if lower_path == "/crossdomain.xml" || lower_path == "/clientaccesspolicy.xml" {
        return lower_body.contains("<?xml") || lower_body.contains("cross-domain-policy");
    }

    // Admin panels, consoles, Tomcat manager
    if lower_path.starts_with("/admin")
        || lower_path.starts_with("/wp-admin")
        || lower_path == "/wp-login.php"
        || lower_path.contains("/administrator")
        || lower_path.contains("/web-console")
        || lower_path.contains("/manager/html")
        || lower_path.contains("/host-manager")
    {
        return lower_body.contains("login")
            || lower_body.contains("password")
            || lower_body.contains("username")
            || lower_body.contains("<form");
    }

    // Laravel Telescope, Horizon, Symfony Profiler, Rails console
    if lower_path.starts_with("/telescope")
        || lower_path.starts_with("/horizon")
        || lower_path.starts_with("/_profiler")
        || lower_path.starts_with("/console")
    {
        return !body.is_empty()
            && (lower_body.contains("telescope")
                || lower_body.contains("horizon")
                || lower_body.contains("profiler")
                || lower_body.contains("console")
                || lower_body.contains("<title>"));
    }

    false
}

pub(super) async fn check_backup_files(
    client: &Client,
    base_url: &Url,
    rule: &Rule,
    max_body_bytes: usize,
    baseline: Option<&ResponseBaseline>,
) -> Vec<ScanFinding> {
    let mut findings = Vec::new();

    let suffixes = [
        ".bak", ".old", ".orig", ".backup", ".tmp", ".save", "~", ".swp", ".swo", ".copy",
    ];
    let standalone_paths = [
        "/backup.zip",
        "/backup.tar.gz",
        "/backup.sql",
        "/dump.sql",
        "/db.sql",
        "/database.sql",
        "/site.zip",
        "/www.tar.gz",
        "/.git/config",
        "/.svn/entries",
        "/.DS_Store",
        "/web.config.bak",
        "/config.php.bak",
        "/.env.bak",
        "/.env.old",
        "/app.config.bak",
        "/settings.py.bak",
        "/config.yml.bak",
        "/wp-config.php.bak",
        "/configuration.php.bak",
    ];

    let current_path = base_url.path().to_string();
    for suffix in &suffixes {
        let mut probe = base_url.clone();
        probe.set_path(&format!("{current_path}{suffix}"));
        probe.set_query(None);
        let Ok(resp) = client.get(probe.as_str()).send().await else {
            continue;
        };
        let status = resp.status().as_u16();
        let headers = resp.headers().clone();
        if status == 200 {
            let body = resp.text().await.unwrap_or_default();
            let cap = body.len().min(max_body_bytes);
            let snippet = &body[..cap];
            let content_type = header_value(&headers, "content-type").unwrap_or_default();
            let is_fallback_page = baseline
                .map(|b| looks_like_baseline_response(status, &content_type, snippet, b))
                .unwrap_or(false);
            if snippet.len() > 50
                && !snippet.to_lowercase().contains("<html")
                && !is_fallback_page
            {
                findings.push(ScanFinding {
                    oob_token: None,
                    id: rule.id.clone(),
                    title: rule.title.clone(),
                    severity: rule.severity.clone(),
                    confidence: "high".to_string(),
                    url: probe.to_string(),
                    parameter: None,
                    location: probe.path().to_string(),
                    evidence: format!(
                        "Backup file accessible (HTTP 200, {} bytes): {}",
                        snippet.len(),
                        sample(snippet, 100)
                    ),
                    remediation: rule.remediation.clone(),
                    references: rule.references.clone(),
                    evidence_request: Some(format_probe_request("GET", &probe, None)),
                    evidence_response: Some(format_probe_response(status, &headers, snippet, 2000)),
                });
                return findings;
            }
        }
    }

    for path in &standalone_paths {
        let mut probe = base_url.clone();
        probe.set_path(path);
        probe.set_query(None);
        let Ok(resp) = client.get(probe.as_str()).send().await else {
            continue;
        };
        let status = resp.status().as_u16();
        let headers = resp.headers().clone();
        if status == 200 {
            let body = resp.text().await.unwrap_or_default();
            let cap = body.len().min(max_body_bytes);
            let snippet = &body[..cap];
            let content_type = header_value(&headers, "content-type").unwrap_or_default();
            let is_fallback_page = baseline
                .map(|b| looks_like_baseline_response(status, &content_type, snippet, b))
                .unwrap_or(false);
            // Same `<html` exclusion as the suffixes loop above -- a real
            // backup/dump file at any of these paths should never actually
            // be an HTML page; a catch-all SPA shell always is.
            if snippet.len() > 30
                && !snippet.to_lowercase().contains("<html")
                && !is_fallback_page
            {
                findings.push(ScanFinding {
                    oob_token: None,
                    id: rule.id.clone(),
                    title: rule.title.clone(),
                    severity: rule.severity.clone(),
                    confidence: "high".to_string(),
                    url: probe.to_string(),
                    parameter: None,
                    location: path.to_string(),
                    evidence: format!(
                        "Sensitive/backup file accessible (HTTP 200): {}",
                        sample(snippet, 100)
                    ),
                    remediation: rule.remediation.clone(),
                    references: rule.references.clone(),
                    evidence_request: Some(format_probe_request("GET", &probe, None)),
                    evidence_response: Some(format_probe_response(status, &headers, snippet, 2000)),
                });
                return findings;
            }
        }
    }

    findings
}

pub(super) async fn check_cors_null_active(
    client: &Client,
    base_url: &Url,
    crawled_urls: &[Url],
    rule: &Rule,
) -> Vec<ScanFinding> {
    let mut findings = Vec::new();

    let mut urls_to_probe: Vec<&Url> = vec![base_url];
    urls_to_probe.extend(crawled_urls.iter().take(10));

    for url in urls_to_probe {
        let Ok(resp) = client
            .get(url.as_str())
            .header("Origin", "null")
            .send()
            .await
        else {
            continue;
        };

        let status = resp.status().as_u16();
        let headers = resp.headers().clone();
        let acao = headers
            .get("access-control-allow-origin")
            .and_then(|v| v.to_str().ok())
            .unwrap_or("")
            .to_lowercase();
        let acac = headers
            .get("access-control-allow-credentials")
            .and_then(|v| v.to_str().ok())
            .unwrap_or("")
            .to_lowercase();

        if acao.trim() == "null" {
            let body = response_text(resp, 2000).await;
            findings.push(ScanFinding {
                oob_token: None,
                id: rule.id.clone(),
                title: rule.title.clone(),
                severity: rule.severity.clone(),
                confidence: "high".to_string(),
                url: url.to_string(),
                parameter: Some("Origin: null".to_string()),
                location: "Access-Control-Allow-Origin header".to_string(),
                evidence: format!(
                    "Server reflects null origin -- ACAO: null, ACAC: {acac}. Sandboxed iframes can make credentialed requests."
                ),
                remediation: rule.remediation.clone(),
                references: rule.references.clone(),
                evidence_request: Some(format!("GET {url}\nOrigin: null")),
                evidence_response: Some(format_probe_response(status, &headers, &body, 2000)),
            });
            return findings;
        }
    }

    findings
}

pub(super) async fn check_http_smuggling(
    client: &Client,
    base_url: &Url,
    rule: &Rule,
) -> Vec<ScanFinding> {
    let mut findings = Vec::new();

    let probe_body = "POST / HTTP/1.1\r\nHost: rulescan-smuggle-probe\r\n\r\nSMUGGLE";

    let Ok(resp) = client
        .post(base_url.as_str())
        .header("Content-Type", "application/x-www-form-urlencoded")
        .header("Content-Length", "0")
        .header("Transfer-Encoding", "chunked")
        .body(format!("0\r\n\r\n{probe_body}"))
        .send()
        .await
    else {
        return findings;
    };

    let status = resp.status().as_u16();
    let headers = resp.headers().clone();
    let body = resp.text().await.unwrap_or_default();

    if body.contains("rulescan-smuggle-probe") {
        findings.push(ScanFinding {
            oob_token: None,
            id: rule.id.clone(),
            title: rule.title.clone(),
            severity: rule.severity.clone(),
            confidence: "medium".to_string(),
            url: base_url.to_string(),
            parameter: Some("Transfer-Encoding / Content-Length".to_string()),
            location: "HTTP/1.1 framing".to_string(),
            evidence: format!(
                "HTTP smuggling: probe host 'rulescan-smuggle-probe' reflected in response (HTTP {status})."
            ),
            remediation: rule.remediation.clone(),
            references: rule.references.clone(),
            evidence_request: Some(format!(
                "POST {}\nContent-Length: 0\nTransfer-Encoding: chunked\n\n{}",
                base_url,
                sample(&format!("0\r\n\r\n{probe_body}"), 2000)
            )),
            evidence_response: Some(format_probe_response(status, &headers, &body, 2000)),
        });
    }

    findings
}

// --- Path-Based Auth Bypass ---
