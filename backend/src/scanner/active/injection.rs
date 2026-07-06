use super::*;

pub(super) async fn check_cmd_injection(
    client: &Client,
    base_url: &Url,
    crawled_urls: &[Url],
    rule: &Rule,
    max_body_bytes: usize,
) -> Vec<ScanFinding> {
    let mut findings = Vec::new();

    // Echo marker: unique string only present if command executes
    let marker = "rs7ci9x";
    let echo_payloads: &[(&str, &str)] = &[
        // Ã¢â€â‚¬Ã¢â€â‚¬ Unix shell metacharacters Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬
        (&format!(";echo {marker}"), "semicolon"),
        (&format!("|echo {marker}"), "pipe"),
        (&format!("||echo {marker}"), "or"),
        (&format!("&&echo {marker}"), "and"),
        (&format!("`echo {marker}`"), "backtick"),
        (&format!("$(echo {marker})"), "subshell"),
        (&format!("& echo {marker} &"), "bg-fork"),
        (&format!("%0aecho%20{marker}"), "newline-encoded"),
        (&format!("%0d%0aecho%20{marker}"), "crlf-encoded"),
        (&format!("';echo {marker};'"), "single-quote-break"),
        (&format!("\";echo {marker};\""), "double-quote-break"),
        // Ã¢â€â‚¬Ã¢â€â‚¬ Windows cmd.exe Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬
        (&format!("& echo {marker}"), "win-amp"),
        (&format!("|echo {marker}"), "win-pipe"),
        (&format!("&& echo {marker}"), "win-and"),
        (&format!("\r\necho {marker}"), "win-crlf"),
        // Ã¢â€â‚¬Ã¢â€â‚¬ IFS / whitespace bypasses Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬
        (&format!(";${{IFS}}echo${{IFS}}{marker}"), "ifs-bypass"),
        (
            &format!(";{marker}=${{IFS}};echo${{IFS}}rs7ci9x"),
            "ifs-var",
        ),
    ];
    // id-output: check for `id` command output patterns
    let id_payloads: &[(&str, &str)] = &[
        (";id", "semicolon"),
        ("|id", "pipe"),
        ("&&id", "and"),
        ("||id", "or"),
        ("$(id)", "subshell"),
        ("`id`", "backtick"),
        (";whoami", "whoami-unix"),
        ("& whoami", "whoami-win"),
        ("%0aid", "newline-id"),
    ];
    let id_sigs: &[&str] = &[
        "uid=0(",  // root
        "uid=33(", // www-data (debian)
        "uid=48(", // apache (rhel)
        "uid=65534(",
        "uid=99(", // nobody variants
        "uid=1000(",
        "uid=1001(",
        "uid=1002(", // first regular users
        "gid=",
        "www-data",
        "nobody",
        "root",
        // Windows whoami output
        "nt authority\\system",
        "nt authority\\network service",
        "iis apppool\\",
    ];

    let cmd_param_names = [
        "cmd", "exec", "command", "ping", "host", "ip", "domain", "filename", "file", "path",
        "dir", "query", "q", "search", "input", "data", "name", "url", "addr",
    ];

    let mut cases: Vec<ProbeCase> = Vec::new();
    for url in crawled_urls {
        let pairs: Vec<(String, String)> = url
            .query_pairs()
            .map(|(k, v)| (k.into_owned(), v.into_owned()))
            .collect();
        for (k, _) in &pairs {
            if cmd_param_names.iter().any(|p| k.to_lowercase().contains(p)) {
                cases.push((url.clone(), pairs.clone(), k.clone()));
            }
        }
    }
    for param in &cmd_param_names {
        cases.push((base_url.clone(), vec![], (*param).to_string()));
    }

    'outer: for (url, orig_pairs, probe_key) in &cases {
        // Baseline must NOT already contain our markers before injection
        let Ok(bl) = client.get(url.clone()).send().await else {
            continue;
        };
        let Ok(bl_bytes) = bl.bytes().await else {
            continue;
        };
        let baseline =
            String::from_utf8_lossy(&bl_bytes[..bl_bytes.len().min(max_body_bytes)]).to_lowercase();
        if baseline.contains(marker) || id_sigs.iter().any(|s| baseline.contains(s)) {
            continue;
        }

        // Echo marker probes
        for (payload, _kind) in echo_payloads {
            let probe_url = build_probe_url(url, orig_pairs, probe_key, payload);
            let Ok(resp) = client.get(probe_url.clone()).send().await else {
                continue;
            };
            let status = resp.status().as_u16();
            let Ok(bytes) = resp.bytes().await else {
                continue;
            };
            let body = String::from_utf8_lossy(&bytes[..bytes.len().min(max_body_bytes)]);
            if body.contains(marker) {
                let idx = body.find(marker).unwrap_or(0);
                let start = idx.saturating_sub(30);
                let end = (idx + 60).min(body.len());
                findings.push(finding(
                    rule, &probe_url, Some(probe_key.clone()), "active probe",
                    format!("OS command injection: payload '{payload}' Ã¢â€ â€™ echo marker appeared in response: ...{}...", sample(&body[start..end], 160)),
                ));
                if let Some(f) = findings.last_mut() {
                    f.evidence_request = Some(format!("GET {probe_url}"));
                    f.evidence_response = Some(format!("HTTP {status}\n\n{}", sample(&body, 1000)));
                }
                break 'outer;
            }
        }

        // id / whoami output probes
        for (payload, _kind) in id_payloads {
            let probe_url = build_probe_url(url, orig_pairs, probe_key, payload);
            let Ok(resp) = client.get(probe_url.clone()).send().await else {
                continue;
            };
            let status = resp.status().as_u16();
            let Ok(bytes) = resp.bytes().await else {
                continue;
            };
            let body =
                String::from_utf8_lossy(&bytes[..bytes.len().min(max_body_bytes)]).to_lowercase();
            for sig in id_sigs {
                if body.contains(sig) {
                    let idx = body.find(sig).unwrap_or(0);
                    let start = idx.saturating_sub(20);
                    let end = (idx + 80).min(body.len());
                    findings.push(finding(
                        rule, &probe_url, Some(probe_key.clone()), "active probe",
                        format!("OS command injection: id/whoami signature '{sig}' found with '{payload}': ...{}...", sample(&body[start..end], 160)),
                    ));
                    if let Some(f) = findings.last_mut() {
                        f.evidence_request = Some(format!("GET {probe_url}"));
                        f.evidence_response =
                            Some(format!("HTTP {status}\n\n{}", sample(&body, 1000)));
                    }
                    break 'outer;
                }
            }
        }
    }

    findings
}

// Ã¢â€â‚¬Ã¢â€â‚¬ SSTI probe Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬

pub(super) async fn check_ssti(
    client: &Client,
    base_url: &Url,
    crawled_urls: &[Url],
    rule: &Rule,
    max_body_bytes: usize,
) -> Vec<ScanFinding> {
    let mut findings = Vec::new();

    // 7777*7777 = 60485929 Ã¢â‚¬â€ very unlikely to appear naturally
    let probe_result = "60485929";
    let payloads: &[&str] = &[
        "{{7777*7777}}",    // Jinja2, Twig, Nunjucks, Pebble
        "${7777*7777}",     // Freemarker, Spring EL, Groovy
        "#{7777*7777}",     // Ruby ERB
        "*{7777*7777}",     // Thymeleaf (selection variable)
        "@(7777*7777)",     // Razor (ASP.NET)
        "<%= 7777*7777 %>", // ERB, EJS
        "${{7777*7777}}",   // Jinja2 alternative
        "{{7777*'7777'}}",  // Twig string arithmetic
    ];

    let mut cases: Vec<ProbeCase> = Vec::new();
    for url in crawled_urls {
        let pairs: Vec<(String, String)> = url
            .query_pairs()
            .map(|(k, v)| (k.into_owned(), v.into_owned()))
            .collect();
        for (k, _) in &pairs {
            cases.push((url.clone(), pairs.clone(), k.clone()));
        }
    }
    let common_params = [
        "q", "search", "template", "name", "msg", "input", "text", "content", "page", "query",
        "lang",
    ];
    append_common_param_cases(&mut cases, base_url, crawled_urls, &common_params, 8, 5);
    cases.truncate(40);

    'outer: for (url, orig_pairs, probe_key) in &cases {
        // Baseline must not already contain the result
        let Ok(bl) = client.get(url.clone()).send().await else {
            continue;
        };
        let Ok(bl_bytes) = bl.bytes().await else {
            continue;
        };
        let baseline = String::from_utf8_lossy(&bl_bytes[..bl_bytes.len().min(max_body_bytes)]);
        if baseline.contains(probe_result) {
            continue;
        }

        for payload in payloads {
            let probe_url = build_probe_url(url, orig_pairs, probe_key, payload);
            let Ok(resp) = client.get(probe_url.clone()).send().await else {
                continue;
            };
            let status = resp.status().as_u16();
            let Ok(bytes) = resp.bytes().await else {
                continue;
            };
            let body = String::from_utf8_lossy(&bytes[..bytes.len().min(max_body_bytes)]);
            if body.contains(probe_result) {
                let idx = body.find(probe_result).unwrap_or(0);
                let start = idx.saturating_sub(50);
                let end = (idx + 70).min(body.len());
                findings.push(finding(
                    rule,
                    &probe_url,
                    Some(probe_key.clone()),
                    "active probe",
                    format!(
                        "SSTI: payload '{payload}' evaluated to {probe_result} Ã¢â‚¬â€ \
server-side template injection confirmed: ...{}...",
                        sample(&body[start..end], 180)
                    ),
                ));
                if let Some(f) = findings.last_mut() {
                    f.evidence_request = Some(format!("GET {probe_url}"));
                    f.evidence_response = Some(format!("HTTP {status}\n\n{}", sample(&body, 1000)));
                }
                break 'outer;
            }
        }
    }

    findings
}

// Ã¢â€â‚¬Ã¢â€â‚¬ Stored XSS probe Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬

pub(super) async fn check_sql_error_probe(
    client: &Client,
    base_url: &Url,
    crawled_urls: &[Url],
    rule: &Rule,
    max_body_bytes: usize,
) -> Vec<ScanFinding> {
    let mut findings = Vec::new();

    // Comprehensive error signatures across all major databases (all lowercase)
    let sql_sigs: &[&str] = &[
        // Ã¢â€â‚¬Ã¢â€â‚¬ MySQL / MariaDB Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬
        "you have an error in your sql syntax",
        "warning: mysql_",
        "warning: mysqli_",
        "mysql_num_rows()",
        "mysql_fetch_array()",
        "mysql_fetch_assoc()",
        "supplied argument is not a valid mysql",
        "column count doesn't match value count",
        "commands out of sync",
        "unknown column",
        // Ã¢â€â‚¬Ã¢â€â‚¬ PostgreSQL Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬
        "pg::syntaxerror",
        "pg::invalidtextrepresentation",
        "syntax error at or near",
        "unterminated quoted string",
        "invalid input syntax for type",
        "operator does not exist: integer",
        "missing from-clause entry for table",
        "subquery must return only one column",
        // Ã¢â€â‚¬Ã¢â€â‚¬ MSSQL / Azure SQL Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬
        "unclosed quotation mark after the character string",
        "quoted string not properly terminated",
        "microsoft ole db provider for sql server",
        "microsoft odbc sql server driver",
        "incorrect syntax near",
        "mssql_query()",
        "sqlsrv_query()",
        "odbc_exec()",
        "syntax error converting",
        "conversion failed when converting",
        "procedure or function",
        "[sql server]",
        "[sqlserver]",
        "sql server error",
        // Ã¢â€â‚¬Ã¢â€â‚¬ Oracle Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬
        "ora-00907",
        "ora-00911",
        "ora-01756",
        "ora-00933",
        "ora-01747",
        "ora-00923",
        "ora-00942",
        "ora-06550",
        "ora-00936",
        "sql command not properly ended",
        "missing expression",
        // Ã¢â€â‚¬Ã¢â€â‚¬ SQLite Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬
        "sqlite3::exception",
        "sqlite_error",
        "sqlite3.operationalerror",
        "sqlite3.programmingerror",
        "unable to open database file",
        "no such column",
        "no such table",
        // Ã¢â€â‚¬Ã¢â€â‚¬ DB2 Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬
        "db2 sql error",
        "sqlcode=-",
        "cli driver incomplete connection string",
        "com.ibm.db2",
        // Ã¢â€â‚¬Ã¢â€â‚¬ Sybase Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬
        "sybase.jdbc",
        "com.sybase.jdbc",
        // Ã¢â€â‚¬Ã¢â€â‚¬ Informix Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬
        "com.informix.jdbc",
        "informixerror",
        // Ã¢â€â‚¬Ã¢â€â‚¬ JDBC / Java ORM (Hibernate, JPA) Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬
        "java.sql.sqlexception",
        "java.sql.syntax",
        "org.hibernate.exception",
        "org.springframework.jdbc",
        "javax.persistence.persistenceexception",
        "entitymanager",
        "hibernateexception",
        "queryexception",
        // Ã¢â€â‚¬Ã¢â€â‚¬ PHP / Laravel / Symfony / Eloquent Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬
        "sqlstate[",
        "illuminate\\database",
        "doctrine\\dbal",
        "a database error occurred",
        "invalid sql statement",
        // Ã¢â€â‚¬Ã¢â€â‚¬ Generic Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬
        "syntax error in query",
        "error in query expression",
        "nativeerror",
        "bad sql grammar",
        "cannot execute query",
        "unexpected end of command",
    ];

    // Multiple probe payloads Ã¢â‚¬â€ first match wins
    let probes: &[(&str, &str)] = &[
        ("'", "single-quote"),
        ("''", "doubled-quote"),
        ("\\", "backslash"),
        ("1' AND '1'='2", "boolean-string"),
        ("1 AND 1=0", "boolean-numeric"),
        ("1 OR 1=1--", "tautology"),
        ("'; SELECT 1--", "stacked-query"),
        ("1 UNION SELECT NULL--", "union-probe"),
        ("1; WAITFOR DELAY '0:0:0'--", "mssql-timing"),
    ];

    // Ã¢â€â‚¬Ã¢â€â‚¬ Probe crawled URL params Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬
    // Baseline cache: fetch the unmodified URL once per URL and remember which
    // signatures already appear there (e.g. docs/error-log pages), so a payload
    // response is only flagged when a signature is newly introduced by the payload.
    let mut baseline_cache: HashMap<String, HashSet<&str>> = HashMap::new();
    async fn baseline_signatures<'a>(
        client: &Client,
        url: &Url,
        sql_sigs: &[&'a str],
        max_body_bytes: usize,
    ) -> HashSet<&'a str> {
        let mut present = HashSet::new();
        let Ok(response) = client.get(url.clone()).send().await else {
            return present;
        };
        let Ok(bytes) = response.bytes().await else {
            return present;
        };
        let body =
            String::from_utf8_lossy(&bytes[..bytes.len().min(max_body_bytes)]).to_lowercase();
        for sig in sql_sigs {
            if body.contains(sig) {
                present.insert(*sig);
            }
        }
        present
    }

    'pages: for url in crawled_urls {
        let orig_pairs: Vec<(String, String)> = url
            .query_pairs()
            .map(|(k, v)| (k.into_owned(), v.into_owned()))
            .collect();
        if orig_pairs.is_empty() {
            continue;
        }

        for (probe_key, _) in &orig_pairs {
            for (payload, payload_name) in probes {
                let mut probe_url = url.clone();
                {
                    let mut qp = probe_url.query_pairs_mut();
                    qp.clear();
                    for (k, v) in &orig_pairs {
                        qp.append_pair(k, if k == probe_key { payload } else { v });
                    }
                }
                let Ok(response) = client.get(probe_url.clone()).send().await else {
                    continue;
                };
                let status = response.status().as_u16();
                let Ok(bytes) = response.bytes().await else {
                    continue;
                };
                let body = String::from_utf8_lossy(&bytes[..bytes.len().min(max_body_bytes)])
                    .to_lowercase();

                for sig in sql_sigs {
                    if !body.contains(sig) {
                        continue;
                    }
                    let key = url.to_string();
                    if !baseline_cache.contains_key(&key) {
                        let sigs = baseline_signatures(client, url, sql_sigs, max_body_bytes).await;
                        baseline_cache.insert(key.clone(), sigs);
                    }
                    if baseline_cache
                        .get(&key)
                        .is_some_and(|present| present.contains(sig))
                    {
                        // Signature already present on the unmodified page — not caused by the payload.
                        continue;
                    }
                    let idx = body.find(sig).unwrap_or(0);
                    let start = idx.saturating_sub(30);
                    let end = (idx + 120).min(body.len());
                    let mut sql_finding = finding(
                        rule, &probe_url, Some(probe_key.clone()), "active probe",
                        format!("SQL error ({payload_name}): '{sig}' triggered with {probe_key}={payload} (absent from baseline response): ...{}...", sample(&body[start..end], 160)),
                    );
                    sql_finding.evidence_request = Some(format!("GET {probe_url}"));
                    sql_finding.evidence_response =
                        Some(format!("HTTP {status}\n\n{}", sample(&body, 2000)));
                    findings.push(sql_finding);
                    break 'pages;
                }
            }
        }
    }

    if !findings.is_empty() {
        return findings;
    }

    // Ã¢â€â‚¬Ã¢â€â‚¬ Fallback: generic param names on base URL Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬
    let generic_params = [
        "id", "search", "q", "query", "user", "name", "page", "item", "cat", "category", "product",
        "article", "post", "tag", "sort", "order", "filter", "type", "lang", "key", "keyword",
    ];
    let mut fallback_cases = Vec::new();
    append_common_param_cases(
        &mut fallback_cases,
        base_url,
        crawled_urls,
        &generic_params,
        10,
        5,
    );
    fallback_cases.truncate(60);

    'fallback: for (url, orig_pairs, probe_key) in &fallback_cases {
        for (payload, payload_name) in probes.iter().take(3) {
            // only top 3 for fallback
            let probe_url = build_probe_url(url, orig_pairs, probe_key, payload);
            let Ok(response) = client.get(probe_url.clone()).send().await else {
                continue;
            };
            let status = response.status().as_u16();
            let Ok(bytes) = response.bytes().await else {
                continue;
            };
            let body =
                String::from_utf8_lossy(&bytes[..bytes.len().min(max_body_bytes)]).to_lowercase();

            for sig in sql_sigs {
                if !body.contains(sig) {
                    continue;
                }
                let key = url.to_string();
                if !baseline_cache.contains_key(&key) {
                    let sigs = baseline_signatures(client, url, sql_sigs, max_body_bytes).await;
                    baseline_cache.insert(key.clone(), sigs);
                }
                if baseline_cache
                    .get(&key)
                    .is_some_and(|present| present.contains(sig))
                {
                    continue;
                }
                let idx = body.find(sig).unwrap_or(0);
                let start = idx.saturating_sub(30);
                let end = (idx + 120).min(body.len());
                let mut sql_finding = finding(
                    rule,
                    &probe_url,
                    Some(probe_key.to_string()),
                    "active probe",
                    format!(
                        "SQL error ({payload_name}): '{sig}' with {probe_key}={payload} (absent from baseline response): ...{}...",
                        sample(&body[start..end], 160)
                    ),
                );
                sql_finding.evidence_request = Some(format!("GET {probe_url}"));
                sql_finding.evidence_response =
                    Some(format!("HTTP {status}\n\n{}", sample(&body, 2000)));
                findings.push(sql_finding);
                break 'fallback;
            }
        }
    }

    findings
}

pub(super) async fn check_nosql_inject(
    client: &Client,
    base_url: &Url,
    crawled_urls: &[Url],
    rule: &Rule,
    max_body_bytes: usize,
) -> Vec<ScanFinding> {
    let mut findings = Vec::new();

    let nosql_param_names = [
        "user", "username", "email", "password", "login", "name", "id", "search", "q", "filter",
    ];
    let error_sigs: &[&str] = &[
        "mongoerror",
        "bsontypeerror",
        "cast to objectid failed",
        "mongoservererror",
        "e11000 duplicate key",
        "invalid bson",
        "invalid operator",
        "unexpected token",
    ];

    let mut cases: Vec<ProbeCase> = Vec::new();
    for url in crawled_urls {
        let pairs: Vec<(String, String)> = url
            .query_pairs()
            .map(|(k, v)| (k.into_owned(), v.into_owned()))
            .collect();
        for (k, _) in &pairs {
            if nosql_param_names
                .iter()
                .any(|p| k.to_lowercase().contains(p))
            {
                cases.push((url.clone(), pairs.clone(), k.clone()));
            }
        }
    }
    for param in &nosql_param_names {
        cases.push((base_url.clone(), vec![], (*param).to_string()));
    }
    cases.truncate(20);

    for (url, orig_pairs, probe_key) in &cases {
        let ne_key = format!("{probe_key}[$ne]");
        let mut probe_url = url.clone();
        {
            let mut qp = probe_url.query_pairs_mut();
            qp.clear();
            for (k, v) in orig_pairs {
                if k == probe_key {
                    continue;
                }
                qp.append_pair(k, v);
            }
            qp.append_pair(&ne_key, "rulescan_nosql_xyz");
        }

        let mut baseline_url = url.clone();
        baseline_url
            .query_pairs_mut()
            .append_pair(probe_key, "rulescan_nosql_xyz");
        let Ok(bl_resp) = client.get(baseline_url.as_str()).send().await else {
            continue;
        };
        let bl_status = bl_resp.status().as_u16();

        let Ok(resp) = client.get(probe_url.as_str()).send().await else {
            continue;
        };
        let status = resp.status().as_u16();
        let headers = resp.headers().clone();
        let body = resp.text().await.unwrap_or_default();
        let cap = body.len().min(max_body_bytes);
        let body_str = &body[..cap];
        let body_lower = body_str.to_lowercase();

        for sig in error_sigs {
            if body_lower.contains(sig) {
                findings.push(ScanFinding {
                    id: rule.id.clone(),
                    title: rule.title.clone(),
                    severity: rule.severity.clone(),
                    confidence: "medium".to_string(),
                    url: probe_url.to_string(),
                    parameter: Some(ne_key.clone()),
                    location: "Query parameter".to_string(),
                    evidence: format!(
                        "NoSQL error '{sig}' with {probe_key}[$ne]=...: {}",
                        sample(body_str, 120)
                    ),
                    remediation: rule.remediation.clone(),
                    references: rule.references.clone(),
                    evidence_request: Some(format_probe_request("GET", &probe_url, None)),
                    evidence_response: Some(format_probe_response(
                        status, &headers, body_str, 2000,
                    )),
                });
                return findings;
            }
        }

        if bl_status >= 400 && status == 200 && body_str.len() > 200 {
            findings.push(ScanFinding {
                id: rule.id.clone(),
                title: rule.title.clone(),
                severity: rule.severity.clone(),
                confidence: "medium".to_string(),
                url: probe_url.to_string(),
                parameter: Some(ne_key.clone()),
                location: "Query parameter".to_string(),
                evidence: format!(
                    "Possible NoSQL auth bypass: {probe_key}=nonexistentÃ¢â€ â€™{bl_status}, {probe_key}[$ne]=nonexistentÃ¢â€ â€™{status}"
                ),
                remediation: rule.remediation.clone(),
                references: rule.references.clone(),
                evidence_request: Some(format!(
                    "Control: GET {}\nProbe: GET {}",
                    baseline_url, probe_url
                )),
                evidence_response: Some(format_probe_response(status, &headers, body_str, 2000)),
            });
            return findings;
        }
    }

    findings
}

pub(super) async fn check_crlf_inject(
    client: &Client,
    base_url: &Url,
    crawled_urls: &[Url],
    rule: &Rule,
) -> Vec<ScanFinding> {
    let mut findings = Vec::new();

    let sentinel_header = "X-Rulescan-Injected";
    let sentinel_val = "crlf-ok";

    let payloads: &[&str] = &[
        "%0d%0aX-Rulescan-Injected:%20crlf-ok",
        "%0aX-Rulescan-Injected:%20crlf-ok",
        "%0d%0a%09X-Rulescan-Injected:%20crlf-ok",
        "%E5%98%8D%E5%98%8AX-Rulescan-Injected:%20crlf-ok",
        "%u000dX-Rulescan-Injected:%20crlf-ok",
    ];

    let common_params = [
        "url", "redirect", "return", "next", "goto", "dest", "callback", "path", "lang", "locale",
        "ref",
    ];

    let mut cases: Vec<ProbeCase> = Vec::new();
    for url in crawled_urls {
        let pairs: Vec<(String, String)> = url
            .query_pairs()
            .map(|(k, v)| (k.into_owned(), v.into_owned()))
            .collect();
        for (k, _) in &pairs {
            cases.push((url.clone(), pairs.clone(), k.clone()));
        }
    }
    for param in &common_params {
        cases.push((base_url.clone(), vec![], (*param).to_string()));
    }
    cases.truncate(15);

    'outer: for (url, orig_pairs, probe_key) in &cases {
        for payload in payloads {
            let probe_url = build_probe_url(url, orig_pairs, probe_key, payload);
            let Ok(resp) = client.get(probe_url.as_str()).send().await else {
                continue;
            };
            let status = resp.status().as_u16();
            let headers = resp.headers().clone();
            for (hname, hval) in &headers {
                if hname.as_str().eq_ignore_ascii_case(sentinel_header)
                    && hval.to_str().unwrap_or("").contains(sentinel_val)
                {
                    findings.push(ScanFinding {
                        id: rule.id.clone(),
                        title: rule.title.clone(),
                        severity: rule.severity.clone(),
                        confidence: "high".to_string(),
                        url: probe_url.to_string(),
                        parameter: Some(probe_key.clone()),
                        location: "HTTP response headers".to_string(),
                        evidence: format!(
                            "CRLF injection confirmed: injected header '{sentinel_header}' appeared in response via '{probe_key}={payload}'"
                        ),
                        remediation: rule.remediation.clone(),
                        references: rule.references.clone(),
                        evidence_request: Some(format_probe_request("GET", &probe_url, None)),
                        evidence_response: Some(format_probe_response(status, &headers, "", 2000)),
                    });
                    break 'outer;
                }
            }
        }
    }

    findings
}

pub(super) async fn check_host_header_inject(
    client: &Client,
    base_url: &Url,
    rule: &Rule,
    max_body_bytes: usize,
) -> Vec<ScanFinding> {
    let mut findings = Vec::new();

    let fake_host = "rulescan-probe.evil.invalid";
    let base = base_url.as_str().trim_end_matches('/');
    let target_urls = [
        base_url.to_string(),
        format!("{base}/reset-password"),
        format!("{base}/forgot-password"),
    ];

    // Sink patterns that indicate the reflected host is actually being used to
    // build a URL (redirect target, link, form action, cache key) rather than
    // merely echoed somewhere harmless like a debug/error dump.
    let url_sink_patterns = [
        format!("//{fake_host}"),
        format!("href=\"http://{fake_host}"),
        format!("href=\"https://{fake_host}"),
        format!("src=\"http://{fake_host}"),
        format!("src=\"https://{fake_host}"),
        format!("action=\"http://{fake_host}"),
        format!("action=\"https://{fake_host}"),
    ];

    for target_url in &target_urls {
        for host_header in &["Host", "X-Forwarded-Host", "X-Host", "X-Original-Host"] {
            let Ok(resp) = client
                .get(target_url)
                .header(*host_header, fake_host)
                .send()
                .await
            else {
                continue;
            };
            let status = resp.status().as_u16();
            let headers = resp.headers().clone();
            let location = resp
                .headers()
                .get("location")
                .and_then(|v| v.to_str().ok())
                .map(|v| v.to_string());
            let body = resp.text().await.unwrap_or_default();
            let cap = body.len().min(max_body_bytes);
            let body_str = &body[..cap];

            if let Some(loc) = location.as_deref().filter(|l| l.contains(fake_host)) {
                findings.push(ScanFinding {
                    id: rule.id.clone(),
                    title: rule.title.clone(),
                    severity: rule.severity.clone(),
                    confidence: "medium".to_string(),
                    url: target_url.to_string(),
                    parameter: Some((*host_header).to_string()),
                    location: "Location header".to_string(),
                    evidence: format!(
                        "{host_header} reflected into redirect target (HTTP {status}): Location: {loc}"
                    ),
                    remediation: rule.remediation.clone(),
                    references: rule.references.clone(),
                    evidence_request: Some(format!(
                        "GET {target_url}\n{host_header}: {fake_host}"
                    )),
                    evidence_response: Some(format_probe_response(status, &headers, body_str, 2000)),
                });
                return findings;
            }

            if let Some(sink) = url_sink_patterns
                .iter()
                .find(|p| body_str.contains(p.as_str()))
            {
                let idx = body_str.find(sink.as_str()).unwrap_or(0);
                let start = idx.saturating_sub(30);
                let end = (idx + 100).min(body_str.len());
                findings.push(ScanFinding {
                    id: rule.id.clone(),
                    title: rule.title.clone(),
                    severity: rule.severity.clone(),
                    confidence: "medium".to_string(),
                    url: target_url.to_string(),
                    parameter: Some((*host_header).to_string()),
                    location: "HTTP response body (URL sink)".to_string(),
                    evidence: format!(
                        "{host_header} reflected into a link/URL sink (HTTP {status}): ...{}...",
                        sample(&body_str[start..end], 160)
                    ),
                    remediation: rule.remediation.clone(),
                    references: rule.references.clone(),
                    evidence_request: Some(format!("GET {target_url}\n{host_header}: {fake_host}")),
                    evidence_response: Some(format_probe_response(
                        status, &headers, body_str, 2000,
                    )),
                });
                return findings;
            }
        }
    }

    findings
}

pub(super) async fn check_ssi_inject(
    client: &Client,
    base_url: &Url,
    crawled_urls: &[Url],
    rule: &Rule,
    max_body_bytes: usize,
) -> Vec<ScanFinding> {
    let mut findings = Vec::new();

    let ssi_payloads: &[&str] = &[
        "<!--#exec cmd=\"id\"-->",
        "<!--#exec%20cmd=\"id\"-->",
        "<!--#echo var=\"DATE_LOCAL\"-->",
        "<!--#printenv-->",
    ];
    let ssi_sigs: &[&str] = &[
        "uid=",
        "gid=",
        "/bin/bash",
        "/bin/sh",
        "SERVER_SOFTWARE",
        "DOCUMENT_ROOT",
        "document_root",
    ];
    let common_params = ["q", "search", "name", "msg", "input", "text", "comment"];

    let mut cases: Vec<ProbeCase> = Vec::new();
    for url in crawled_urls {
        let pairs: Vec<(String, String)> = url
            .query_pairs()
            .map(|(k, v)| (k.into_owned(), v.into_owned()))
            .collect();
        for (k, _) in &pairs {
            cases.push((url.clone(), pairs.clone(), k.clone()));
        }
    }
    for param in &common_params {
        cases.push((base_url.clone(), vec![], (*param).to_string()));
    }
    cases.truncate(15);

    'outer: for (url, orig_pairs, probe_key) in &cases {
        for payload in ssi_payloads {
            let probe_url = build_probe_url(url, orig_pairs, probe_key, payload);
            let Ok(resp) = client.get(probe_url.as_str()).send().await else {
                continue;
            };
            let status = resp.status().as_u16();
            let headers = resp.headers().clone();
            let Ok(bytes) = resp.bytes().await else {
                continue;
            };
            let cap = bytes.len().min(max_body_bytes);
            let body = String::from_utf8_lossy(&bytes[..cap]).to_lowercase();
            for sig in ssi_sigs {
                if body.contains(sig) {
                    let idx = body.find(sig).unwrap_or(0);
                    let start = idx.saturating_sub(20);
                    let end = (idx + 80).min(body.len());
                    findings.push(ScanFinding {
                        id: rule.id.clone(),
                        title: rule.title.clone(),
                        severity: rule.severity.clone(),
                        confidence: "high".to_string(),
                        url: probe_url.to_string(),
                        parameter: Some(probe_key.clone()),
                        location: "Response body".to_string(),
                        evidence: format!(
                            "SSI injection: '{payload}' Ã¢â€ â€™ '{sig}': ...{}...",
                            sample(&body[start..end], 160)
                        ),
                        remediation: rule.remediation.clone(),
                        references: rule.references.clone(),
                        evidence_request: Some(format_probe_request("GET", &probe_url, None)),
                        evidence_response: Some(format_probe_response(
                            status, &headers, &body, 2000,
                        )),
                    });
                    break 'outer;
                }
            }
        }
    }

    findings
}

pub(super) async fn check_ldap_inject(
    client: &Client,
    base_url: &Url,
    crawled_urls: &[Url],
    rule: &Rule,
    max_body_bytes: usize,
) -> Vec<ScanFinding> {
    let mut findings = Vec::new();

    let ldap_payloads: &[&str] = &[
        "*",
        "*)(uid=*))(|(uid=*",
        "admin)(&(password=*)",
        "*)(objectClass=*",
    ];
    let ldap_error_sigs: &[&str] = &[
        "ldap_bind",
        "ldap_search",
        "ldaperror",
        "ldap error",
        "invalid dn",
        "invalid filter",
        "bad search filter",
        "javax.naming.namingexception",
        "com.sun.jndi.ldap",
        "org.springframework.ldap",
        "ldap exception",
    ];
    let ldap_params = [
        "user", "username", "email", "cn", "uid", "login", "name", "search", "q",
    ];

    let mut cases: Vec<ProbeCase> = Vec::new();
    for url in crawled_urls {
        let pairs: Vec<(String, String)> = url
            .query_pairs()
            .map(|(k, v)| (k.into_owned(), v.into_owned()))
            .collect();
        for (k, _) in &pairs {
            if ldap_params.iter().any(|p| k.to_lowercase().contains(p)) {
                cases.push((url.clone(), pairs.clone(), k.clone()));
            }
        }
    }
    for param in &ldap_params {
        cases.push((base_url.clone(), vec![], (*param).to_string()));
    }
    cases.truncate(15);

    'outer: for (url, orig_pairs, probe_key) in &cases {
        for payload in ldap_payloads {
            let probe_url = build_probe_url(url, orig_pairs, probe_key, payload);
            let Ok(resp) = client.get(probe_url.as_str()).send().await else {
                continue;
            };
            let status = resp.status().as_u16();
            let headers = resp.headers().clone();
            let Ok(bytes) = resp.bytes().await else {
                continue;
            };
            let cap = bytes.len().min(max_body_bytes);
            let body = String::from_utf8_lossy(&bytes[..cap]).to_lowercase();
            for sig in ldap_error_sigs {
                if body.contains(sig) {
                    let idx = body.find(sig).unwrap_or(0);
                    let start = idx.saturating_sub(30);
                    let end = (idx + 120).min(body.len());
                    findings.push(ScanFinding {
                        id: rule.id.clone(),
                        title: rule.title.clone(),
                        severity: rule.severity.clone(),
                        confidence: "medium".to_string(),
                        url: probe_url.to_string(),
                        parameter: Some(probe_key.clone()),
                        location: "Response body".to_string(),
                        evidence: format!(
                            "LDAP error '{sig}' with payload '{payload}': ...{}...",
                            sample(&body[start..end], 160)
                        ),
                        remediation: rule.remediation.clone(),
                        references: rule.references.clone(),
                        evidence_request: Some(format_probe_request("GET", &probe_url, None)),
                        evidence_response: Some(format_probe_response(
                            status, &headers, &body, 2000,
                        )),
                    });
                    break 'outer;
                }
            }
        }
    }

    findings
}

pub(super) async fn check_el_inject(
    client: &Client,
    base_url: &Url,
    crawled_urls: &[Url],
    rule: &Rule,
    max_body_bytes: usize,
) -> Vec<ScanFinding> {
    let mut findings = Vec::new();

    let payloads: &[(&str, &str, &str)] = &[
        ("${7777*7777}", "Spring/JSP EL", "60481729"),
        ("#{7777*7777}", "Unified EL / Thymeleaf", "60481729"),
        ("%{7777*7777}", "OGNL (Struts2)", "60481729"),
        (
            "${T(java.lang.Math).multiplyExact(7777,7777)}",
            "Spring SpEL T()",
            "60481729",
        ),
    ];
    let common_params = [
        "q", "search", "name", "input", "text", "value", "msg", "template",
    ];

    let mut cases: Vec<ProbeCase> = Vec::new();
    for url in crawled_urls {
        let pairs: Vec<(String, String)> = url
            .query_pairs()
            .map(|(k, v)| (k.into_owned(), v.into_owned()))
            .collect();
        for (k, _) in &pairs {
            cases.push((url.clone(), pairs.clone(), k.clone()));
        }
    }
    append_common_param_cases(&mut cases, base_url, crawled_urls, &common_params, 8, 5);
    cases.truncate(20);

    'outer: for (url, orig_pairs, probe_key) in &cases {
        let baseline_url = build_probe_url(url, orig_pairs, probe_key, "rulescan_el_baseline");
        let Ok(bl) = client.get(baseline_url.as_str()).send().await else {
            continue;
        };
        let bl_body = bl.text().await.unwrap_or_default();

        for (payload, engine, expected_result) in payloads {
            if bl_body.contains(expected_result) {
                continue;
            }
            let probe_url = build_probe_url(url, orig_pairs, probe_key, payload);
            let Ok(resp) = client.get(probe_url.as_str()).send().await else {
                continue;
            };
            let status = resp.status().as_u16();
            let headers = resp.headers().clone();
            let Ok(bytes) = resp.bytes().await else {
                continue;
            };
            let cap = bytes.len().min(max_body_bytes);
            let body = String::from_utf8_lossy(&bytes[..cap]);
            if body.contains(expected_result) && !body.contains(payload) {
                let idx = body.find(expected_result).unwrap_or(0);
                let start = idx.saturating_sub(40);
                let end = (idx + 80).min(body.len());
                findings.push(ScanFinding {
                    id: rule.id.clone(),
                    title: rule.title.clone(),
                    severity: rule.severity.clone(),
                    confidence: "high".to_string(),
                    url: probe_url.to_string(),
                    parameter: Some(probe_key.clone()),
                    location: "Query parameter".to_string(),
                    evidence: format!(
                        "EL injection ({engine}): '{payload}' evaluated to {expected_result}: ...{}...",
                        sample(&body[start..end], 160)
                    ),
                    remediation: rule.remediation.clone(),
                    references: rule.references.clone(),
                    evidence_request: Some(format_probe_request("GET", &probe_url, None)),
                    evidence_response: Some(format_probe_response(status, &headers, &body, 2000)),
                });
                break 'outer;
            }
        }
    }

    findings
}

pub(super) async fn check_prototype_pollution(
    client: &Client,
    base_url: &Url,
    crawled_urls: &[Url],
    rule: &Rule,
    max_body_bytes: usize,
) -> Vec<ScanFinding> {
    let mut findings = Vec::new();

    let pp_payloads: &[(&str, &str)] = &[
        ("__proto__[rulescan_pp]", "pp_marker_value"),
        ("constructor[prototype][rulescan_pp]", "pp_marker_value"),
        ("__proto__.rulescan_pp", "pp_marker_value"),
    ];
    let marker = "pp_marker_value";
    let error_sigs: &[&str] = &[
        "typeerror",
        "cannot set property",
        "cannot read property",
        "object.prototype",
        "__proto__",
        "prototype pollution",
    ];

    let mut urls_to_probe: Vec<&Url> = vec![base_url];
    urls_to_probe.extend(crawled_urls.iter().take(5));

    // Baseline cache: an unmodified fetch per URL, so common client-JS error
    // strings (typeerror, __proto__ polyfill mentions, etc.) that are already
    // present on the page don't get misattributed to the payload.
    let mut baseline_cache: HashMap<String, HashSet<&str>> = HashMap::new();

    for url in urls_to_probe {
        for (pp_key, pp_val) in pp_payloads {
            let mut probe = url.clone();
            probe.query_pairs_mut().append_pair(pp_key, pp_val);

            let Ok(resp) = client.get(probe.as_str()).send().await else {
                continue;
            };
            let status = resp.status().as_u16();
            let headers = resp.headers().clone();
            let Ok(bytes) = resp.bytes().await else {
                continue;
            };
            let cap = bytes.len().min(max_body_bytes);
            let body = String::from_utf8_lossy(&bytes[..cap]);
            let body_lower = body.to_lowercase();

            if body.contains(marker) {
                findings.push(ScanFinding {
                    id: rule.id.clone(),
                    title: rule.title.clone(),
                    severity: rule.severity.clone(),
                    confidence: "low".to_string(),
                    url: probe.to_string(),
                    parameter: Some((*pp_key).to_string()),
                    location: "Response body".to_string(),
                    evidence: format!(
                        "Prototype pollution marker reflected: '{pp_key}={pp_val}' appeared in response."
                    ),
                    remediation: rule.remediation.clone(),
                    references: rule.references.clone(),
                    evidence_request: Some(format_probe_request("GET", &probe, None)),
                    evidence_response: Some(format_probe_response(status, &headers, &body, 2000)),
                });
                return findings;
            }

            let key = url.to_string();
            if !baseline_cache.contains_key(&key) {
                let mut present = HashSet::new();
                if let Ok(baseline_resp) = client.get(url.as_str()).send().await {
                    if let Ok(baseline_bytes) = baseline_resp.bytes().await {
                        let baseline_cap = baseline_bytes.len().min(max_body_bytes);
                        let baseline_lower =
                            String::from_utf8_lossy(&baseline_bytes[..baseline_cap]).to_lowercase();
                        for sig in error_sigs {
                            if baseline_lower.contains(sig) {
                                present.insert(*sig);
                            }
                        }
                    }
                }
                baseline_cache.insert(key.clone(), present);
            }
            let baseline_present = baseline_cache.get(&key);

            for sig in error_sigs {
                if !body_lower.contains(sig) {
                    continue;
                }
                if baseline_present.is_some_and(|present| present.contains(sig)) {
                    // Already present on the unmodified page — not caused by the payload.
                    continue;
                }
                findings.push(ScanFinding {
                    id: rule.id.clone(),
                    title: rule.title.clone(),
                    severity: rule.severity.clone(),
                    confidence: "low".to_string(),
                    url: probe.to_string(),
                    parameter: Some((*pp_key).to_string()),
                    location: "Response body".to_string(),
                    evidence: format!(
                        "Possible prototype pollution: error '{sig}' with '{pp_key}={pp_val}' (absent from baseline response)"
                    ),
                    remediation: rule.remediation.clone(),
                    references: rule.references.clone(),
                    evidence_request: Some(format_probe_request("GET", &probe, None)),
                    evidence_response: Some(format_probe_response(status, &headers, &body, 2000)),
                });
                return findings;
            }
        }
    }

    findings
}
