use super::*;

pub(super) async fn check_graphql(
    client: &Client,
    base_url: &Url,
    rule: &Rule,
    max_body_bytes: usize,
) -> Vec<ScanFinding> {
    let mut findings = Vec::new();

    let graphql_paths = [
        "/graphql",
        "/api/graphql",
        "/v1/graphql",
        "/query",
        "/api/query",
        "/gql",
        "/api/gql",
        "/graphql/v1",
        "/graphql/v2",
        "/graph",
        "/api/graph",
        "/graphiql",
        "/playground",
    ];

    // Introspection query -- minimal version
    let introspection_query = r#"{"query":"{ __schema { queryType { name } } }"}"#;
    // Injection probe -- check if field errors reveal interesting info
    let injection_probe = r#"{"query":"{ __typename }"}"#;

    for path in &graphql_paths {
        let mut url = base_url.clone();
        url.set_path(path);

        // POST introspection
        let Ok(resp) = client
            .post(url.as_str())
            .header("Content-Type", "application/json")
            .body(introspection_query)
            .send()
            .await
        else {
            continue;
        };

        let status = resp.status().as_u16();
        let headers = resp.headers().clone();
        let raw = resp.text().await.unwrap_or_default();
        let cap = raw.len().min(max_body_bytes);
        let body = raw[..cap].to_string();

        // GraphQL introspection returns __schema / queryType in a data object
        if (status == 200 || status == 201)
            && body.contains("__schema")
            && body.contains("queryType")
        {
            findings.push(ScanFinding {
                oob_token: None,
                id: rule.id.clone(),
                title: rule.title.clone(),
                severity: rule.severity.clone(),
                confidence: "high".to_string(),
                url: url.to_string(),
                parameter: Some("POST body".to_string()),
                location: path.to_string(),
                evidence: format!(
                    "GraphQL introspection enabled at {path}. Response contains __schema/queryType. Schema exposure allows attackers to map all types and fields."
                ),
                remediation: rule.remediation.clone(),
                references: rule.references.clone(),
                evidence_request: Some(format_probe_request("POST", &url, Some(introspection_query))),
                evidence_response: Some(format_probe_response(status, &headers, &body, 2000)),
            });
            return findings; // one confirmed endpoint is enough
        }

        // Even if introspection is disabled, check for GraphQL endpoint presence
        // (error messages like "Must provide query string" or "Unexpected <EOF>")
        if status != 404
            && (body.contains("\"errors\"")
                && (body.contains("query")
                    || body.contains("syntax")
                    || body.contains("GraphQL")
                    || body.contains("graphql")))
        {
            // GraphQL exists but introspection might be disabled
            // Try the injection probe
            let Ok(probe_resp) = client
                .post(url.as_str())
                .header("Content-Type", "application/json")
                .body(injection_probe)
                .send()
                .await
            else {
                continue;
            };
            let probe_status = probe_resp.status().as_u16();
            let probe_headers = probe_resp.headers().clone();
            let probe_body = probe_resp.text().await.unwrap_or_default();
            if probe_body.contains("\"__typename\"") || probe_body.contains("\"data\"") {
                findings.push(ScanFinding {
                    oob_token: None,
                    id: rule.id.clone(),
                    title: rule.title.clone(),
                    severity: rule.severity.clone(),
                    confidence: "medium".to_string(),
                    url: url.to_string(),
                    parameter: Some("POST body".to_string()),
                    location: path.to_string(),
                    evidence: format!(
                        "GraphQL endpoint detected at {path} (introspection disabled). Basic __typename query succeeded -- endpoint is live and executable."
                    ),
                    remediation: rule.remediation.clone(),
                    references: rule.references.clone(),
                    evidence_request: Some(format_probe_request("POST", &url, Some(injection_probe))),
                    evidence_response: Some(format_probe_response(
                        probe_status,
                        &probe_headers,
                        &probe_body,
                        2000,
                    )),
                });
                return findings;
            }
        }
    }

    findings
}

pub(super) async fn check_openapi_schema(
    client: &Client,
    base_url: &Url,
    rule: &Rule,
    max_body_bytes: usize,
) -> Vec<ScanFinding> {
    let schema_paths = [
        "/openapi.json",
        "/swagger.json",
        "/api-docs",
        "/api/docs",
        "/v3/api-docs",
        "/swagger/v1/swagger.json",
        "/swagger/v2/swagger.json",
        "/swagger-ui/swagger.json",
    ];

    for path in schema_paths {
        let Ok(url) = base_url.join(path) else {
            continue;
        };
        let Ok(resp) = client.get(url.clone()).send().await else {
            continue;
        };
        let status = resp.status().as_u16();
        if status == 404 || status == 410 {
            continue;
        }
        let headers = resp.headers().clone();
        let body = response_text(resp, max_body_bytes.min(1_500_000)).await;
        let Ok(value) = serde_json::from_str::<serde_json::Value>(&body) else {
            continue;
        };

        let path_count = value
            .get("paths")
            .and_then(|paths| paths.as_object())
            .map(|paths| paths.len())
            .unwrap_or(0);
        let has_openapi_marker = value.get("openapi").is_some()
            || value.get("swagger").is_some()
            || value
                .get("info")
                .and_then(|info| info.as_object())
                .is_some();

        if status < 400 && has_openapi_marker && path_count > 0 {
            let examples = value
                .get("paths")
                .and_then(|paths| paths.as_object())
                .map(|paths| paths.keys().take(8).cloned().collect::<Vec<_>>().join(", "))
                .unwrap_or_else(|| "n/a".to_string());

            return vec![ScanFinding {
                oob_token: None,
                id: rule.id.clone(),
                title: rule.title.clone(),
                severity: rule.severity.clone(),
                confidence: "high".to_string(),
                url: url.to_string(),
                parameter: None,
                location: path.to_string(),
                evidence: format!(
                    "Public OpenAPI/Swagger schema exposed at {path}; {path_count} documented API path(s) visible. Examples: {examples}"
                ),
                remediation: rule.remediation.clone(),
                references: rule.references.clone(),
                evidence_request: Some(format_probe_request("GET", &url, None)),
                evidence_response: Some(format_probe_response(status, &headers, &body, 3000)),
            }];
        }
    }

    Vec::new()
}

// ---
// NEW PASSIVE CHECKS
// ---
