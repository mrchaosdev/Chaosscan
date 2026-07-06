use super::*;

pub(super) async fn check_reflected_xss(
    client: &Client,
    base_url: &Url,
    crawled_urls: &[Url],
    form_probes: &[FormProbe],
    rule: &Rule,
    max_body_bytes: usize,
) -> Vec<ScanFinding> {
    let mut findings = Vec::new();
    let nonce = "xss7rs"; // short, unique, unlikely to appear naturally

    // Build test cases: (page_url, orig_pairs, param_to_probe)
    // Crawled URLs with real query params first, then generic params on base URL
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
        "q",
        "search",
        "query",
        "s",
        "id",
        "name",
        "input",
        "text",
        "msg",
        "message",
        "keyword",
        "term",
        "value",
        "comment",
        "p",
        "title",
        "body",
        "content",
        "description",
        "note",
        "error",
        "redirect",
        "return",
        "next",
        "url",
        "page",
        "ref",
        "from",
        "to",
        "tag",
        "lang",
        "locale",
        "filter",
        "sort",
        "type",
    ];
    append_common_param_cases(&mut cases, base_url, crawled_urls, &common_params, 10, 6);
    cases.truncate(80);

    'outer: for (url, orig_pairs, probe_key) in &cases {
        // Ã¢â€â‚¬Ã¢â€â‚¬ Step 1: confirm reflection with a safe nonce Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬
        let nonce_val = format!("{nonce}{probe_key}");
        let nonce_url = build_probe_url(url, orig_pairs, probe_key, &nonce_val);

        let Ok(r1) = client.get(nonce_url).send().await else {
            continue;
        };
        let ct = r1
            .headers()
            .get("content-type")
            .and_then(|v| v.to_str().ok())
            .unwrap_or("")
            .to_lowercase();
        let Ok(b1) = r1.bytes().await else { continue };
        let body1 = String::from_utf8_lossy(&b1[..b1.len().min(max_body_bytes)]);

        // Only HTML responses can have XSS
        let body1_lower = body1.to_lowercase();
        let is_html = ct.contains("text/html")
            || (ct.is_empty()
                && (body1_lower.contains("<html") || body1_lower.contains("<!doctype")));
        if !is_html || !body1.contains(nonce_val.as_str()) {
            continue;
        }

        // Ã¢â€â‚¬Ã¢â€â‚¬ Step 2: probe with dangerous chars, check if unescaped Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬
        let xss_val = format!("{nonce}<\"'>");
        let xss_url = build_probe_url(url, orig_pairs, probe_key, &xss_val);
        let xss_url_str = xss_url.to_string();

        let Ok(r2) = client.get(xss_url).send().await else {
            continue;
        };
        let status2 = r2.status().as_u16();
        let Ok(b2) = r2.bytes().await else { continue };
        let body2 = String::from_utf8_lossy(&b2[..b2.len().min(max_body_bytes)]);

        // Unescaped '<' means HTML injection Ã¢â€ â€™ XSS
        let raw_lt = format!("{nonce}<");
        let safe_lt = format!("{nonce}&lt;");
        if body2.contains(raw_lt.as_str()) && !body2.contains(safe_lt.as_str()) {
            let idx = body2.find(raw_lt.as_str()).unwrap_or(0);
            let start = idx.saturating_sub(60);
            let end = (idx + 100).min(body2.len());
            findings.push(finding(
                rule, url, Some(probe_key.clone()), "active probe",
                format!(
                    "Parameter '{probe_key}' reflects unescaped '<' in HTML Ã¢â‚¬â€ XSS injection likely: ...{}...",
                    sample(&body2[start..end], 200)
                ),
            ));
            if let Some(f) = findings.last_mut() {
                f.evidence_request = Some(format!("GET {xss_url_str}"));
                f.evidence_response = Some(format!("HTTP {status2}\n\n{}", sample(&body2, 1000)));
            }
            break 'outer;
        }

        // Unescaped '"' in an attribute context Ã¢â€ â€™ attribute injection / XSS
        let raw_dq = format!("{nonce}\"");
        if body2.contains(raw_dq.as_str()) {
            let idx = body2.find(raw_dq.as_str()).unwrap_or(0);
            let start = idx.saturating_sub(60);
            let end = (idx + 100).min(body2.len());
            findings.push(finding(
                rule, url, Some(probe_key.clone()), "active probe",
                format!(
                    "Parameter '{probe_key}' reflects unescaped '\"' in attribute context Ã¢â‚¬â€ XSS possible: ...{}...",
                    sample(&body2[start..end], 200)
                ),
            ));
            if let Some(f) = findings.last_mut() {
                f.evidence_request = Some(format!("GET {xss_url_str}"));
                f.evidence_response = Some(format!("HTTP {status2}\n\n{}", sample(&body2, 1000)));
            }
            break 'outer;
        }

        // Ã¢â€â‚¬Ã¢â€â‚¬ Step 3: JS context check Ã¢â‚¬â€ nonce in <script> block without escaping Ã¢â€â‚¬Ã¢â€â‚¬
        // Inject a JS-breaking payload and check if it appears inside script tags
        let js_val = format!("{nonce}'-alert(1)-'");
        let js_url = build_probe_url(url, orig_pairs, probe_key, &js_val);
        let js_url_str = js_url.to_string();
        let Ok(r3) = client.get(js_url).send().await else {
            continue;
        };
        let status3 = r3.status().as_u16();
        let Ok(b3) = r3.bytes().await else { continue };
        let body3 = String::from_utf8_lossy(&b3[..b3.len().min(max_body_bytes)]);

        // Check if our marker appears inside a <script> block
        if let Some(script_start) = body3.to_lowercase().find("<script") {
            let script_area = &body3[script_start..];
            if script_area.contains(nonce)
                && !script_area.contains(&format!("{nonce}\\x27"))
                && !script_area.contains(&format!("{nonce}\\'"))
            {
                let idx = script_area.find(nonce).unwrap_or(0) + script_start;
                let start = idx.saturating_sub(40);
                let end = (idx + 120).min(body3.len());
                findings.push(finding(
                    rule, url, Some(probe_key.clone()), "active probe",
                    format!(
                        "Parameter '{probe_key}' reflects unescaped value inside <script> block Ã¢â‚¬â€ JS injection / XSS: ...{}...",
                        sample(&body3[start..end], 200)
                    ),
                ));
                if let Some(f) = findings.last_mut() {
                    f.evidence_request = Some(format!("GET {js_url_str}"));
                    f.evidence_response =
                        Some(format!("HTTP {status3}\n\n{}", sample(&body3, 1000)));
                }
                break 'outer;
            }
        }
    }

    if findings.is_empty() {
        findings.extend(
            check_reflected_xss_forms(client, form_probes, rule, nonce, max_body_bytes).await,
        );
    }

    findings
}

// Ã¢â€â‚¬Ã¢â€â‚¬ Rate limiting probe Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬

pub(super) async fn check_reflected_xss_forms(
    client: &Client,
    form_probes: &[FormProbe],
    rule: &Rule,
    nonce: &str,
    max_body_bytes: usize,
) -> Vec<ScanFinding> {
    let mut findings = Vec::new();

    'forms: for form in form_probes.iter().take(10) {
        let input_names = form_probe_input_names(form);
        if input_names.is_empty() {
            continue;
        }

        let nonce_val = format!("{nonce}form");
        let params = input_names
            .iter()
            .map(|name| (name.clone(), nonce_val.clone()))
            .collect::<Vec<_>>();
        let Ok((_, body1, _)) = send_form_probe(client, form, &params, max_body_bytes).await else {
            continue;
        };
        let body1_lower = body1.to_lowercase();
        let is_html = body1_lower.contains("<html")
            || body1_lower.contains("<!doctype")
            || body1_lower.contains("<form");
        if !is_html || !body1.contains(&nonce_val) {
            continue;
        }

        let xss_val = format!("{nonce}<\"'>");
        let params = input_names
            .iter()
            .map(|name| (name.clone(), xss_val.clone()))
            .collect::<Vec<_>>();
        let Ok((probe_url, body2, status2)) =
            send_form_probe(client, form, &params, max_body_bytes).await
        else {
            continue;
        };

        let raw_lt = format!("{nonce}<");
        let safe_lt = format!("{nonce}&lt;");
        if body2.contains(&raw_lt) && !body2.contains(&safe_lt) {
            let idx = body2.find(&raw_lt).unwrap_or(0);
            let start = idx.saturating_sub(60);
            let end = (idx + 100).min(body2.len());
            let mut xss_finding = finding(
                rule,
                &probe_url,
                Some(input_names.join(",")),
                "HTML form submission",
                format!(
                    "Form submission reflects unescaped '<' in HTML response: ...{}...",
                    sample(&body2[start..end], 200)
                ),
            );
            xss_finding.evidence_request = Some(format!(
                "{} {probe_url}\n\n{}",
                if form.method.eq_ignore_ascii_case("get") {
                    "GET"
                } else {
                    "POST"
                },
                params
                    .iter()
                    .map(|(k, v)| format!("{k}={v}"))
                    .collect::<Vec<_>>()
                    .join("&")
            ));
            xss_finding.evidence_response =
                Some(format!("HTTP {status2}\n\n{}", sample(&body2, 1000)));
            findings.push(xss_finding);
            break 'forms;
        }
    }

    findings
}

fn form_probe_input_names(form: &FormProbe) -> Vec<String> {
    let mut names = form
        .input_names
        .iter()
        .filter(|name| {
            let lower = name.to_lowercase();
            !is_csrf_token_name(&lower)
                && !lower.contains("password")
                && !lower.contains("passwd")
                && !lower.contains("token")
        })
        .take(6)
        .cloned()
        .collect::<Vec<_>>();
    if names.is_empty() {
        names.push("q".to_string());
    }
    names
}

async fn send_form_probe(
    client: &Client,
    form: &FormProbe,
    params: &[(String, String)],
    max_body_bytes: usize,
) -> Result<(Url, String, u16)> {
    let (url, response) = if form.method.eq_ignore_ascii_case("get") {
        let mut url = form.action_url.clone();
        {
            let mut query = url.query_pairs_mut();
            for (name, value) in params {
                query.append_pair(name, value);
            }
        }
        let response = client.get(url.clone()).send().await?;
        (url, response)
    } else {
        let response = client
            .post(form.action_url.clone())
            .form(params)
            .send()
            .await?;
        (form.action_url.clone(), response)
    };

    let status = response.status().as_u16();
    let bytes = response.bytes().await?;
    let cap = bytes.len().min(max_body_bytes);
    Ok((
        url,
        String::from_utf8_lossy(&bytes[..cap]).to_string(),
        status,
    ))
}

pub(super) async fn check_stored_xss(
    client: &Client,
    base_url: &Url,
    crawled_urls: &[Url],
    form_actions: &[Url],
    rule: &Rule,
    max_body_bytes: usize,
) -> Vec<ScanFinding> {
    let mut findings = Vec::new();

    let nonce = "sxss7rs";
    let xss_val = format!("{nonce}<script>1</script>");

    // Common field names to inject into
    let fields = [
        "comment",
        "content",
        "text",
        "message",
        "body",
        "review",
        "feedback",
        "note",
        "title",
        "description",
        "name",
        "subject",
        "post",
        "reply",
        "data",
    ];

    // Build submission targets: discovered form actions + known paths
    let mut seen = HashSet::new();
    let mut targets: Vec<Url> = Vec::new();

    for url in form_actions {
        if seen.insert(url.to_string()) {
            targets.push(url.clone());
        }
    }
    for path in &[
        "/api/comments",
        "/api/messages",
        "/api/feedback",
        "/api/reviews",
        "/api/posts",
        "/comment",
        "/submit",
        "/api/submit",
        "/contact",
        "/api/note",
        "/api/reply",
        "/guest-book",
        "/api/guest",
    ] {
        if let Ok(url) = base_url.join(path) {
            if seen.insert(url.to_string()) {
                targets.push(url);
            }
        }
    }

    // Pages to re-check after submission (where stored content might surface)
    let check_pages: Vec<Url> = std::iter::once(base_url.clone())
        .chain(crawled_urls.iter().take(8).cloned())
        .collect();

    'targets: for target in &targets {
        for field in &fields {
            // Submit the XSS payload
            let form_data = vec![(*field, xss_val.as_str())];
            let Ok(resp) = client.post(target.clone()).form(&form_data).send().await else {
                continue;
            };

            // Check POST response itself + redirect destination
            let final_url = resp.url().clone();
            let Ok(bytes) = resp.bytes().await else {
                continue;
            };
            let post_body = String::from_utf8_lossy(&bytes[..bytes.len().min(max_body_bytes)]);

            let raw_lt = format!("{nonce}<");
            let safe_lt = format!("{nonce}&lt;");

            if post_body.contains(raw_lt.as_str()) && !post_body.contains(safe_lt.as_str()) {
                findings.push(finding(
                    rule,
                    target,
                    Some(format!("field={field}")),
                    "active probe",
                    format!(
                        "Stored XSS: payload via '{field}' reflected unescaped in POST response"
                    ),
                ));
                break 'targets;
            }

            // If redirect happened, check the redirect destination
            if final_url != *target {
                let Ok(rr) = client.get(final_url.clone()).send().await else {
                    continue;
                };
                let Ok(rb) = rr.bytes().await else { continue };
                let redirect_body = String::from_utf8_lossy(&rb[..rb.len().min(max_body_bytes)]);
                if redirect_body.contains(raw_lt.as_str())
                    && !redirect_body.contains(safe_lt.as_str())
                {
                    findings.push(finding(
                        rule, &final_url, Some(format!("field={field} submitted to {target}")), "active probe",
                        format!("Stored XSS: payload via '{field}' appeared unescaped on redirect destination"),
                    ));
                    break 'targets;
                }
            }

            // Check known display pages for the stored payload
            for page_url in &check_pages {
                let Ok(pr) = client.get(page_url.clone()).send().await else {
                    continue;
                };
                let Ok(pb) = pr.bytes().await else { continue };
                let page_body = String::from_utf8_lossy(&pb[..pb.len().min(max_body_bytes)]);
                if page_body.contains(raw_lt.as_str()) && !page_body.contains(safe_lt.as_str()) {
                    findings.push(finding(
                        rule,
                        page_url,
                        Some(format!("field={field} submitted to {target}")),
                        "active probe",
                        format!(
                            "Stored XSS: payload via '{field}' appeared unescaped on {page_url}"
                        ),
                    ));
                    break 'targets;
                }
            }

            break; // only try first successful field name per endpoint
        }
    }

    findings
}

// Ã¢â€â‚¬Ã¢â€â‚¬ IDOR probe Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬Ã¢â€â‚¬
