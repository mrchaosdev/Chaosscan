# Chaos

Chaos is a local-first web security assessment workbench for authorized web application testing. It combines a Rust/Axum backend, a Rust worker, PostgreSQL persistence, a Next.js frontend, a JSON rule pack, and optional OWASP ZAP orchestration.

The goal is not to clone Acunetix one-to-one. The goal is a practical analyst workbench: scoped scans, background jobs, authenticated testing, evidence-backed findings, customer/job history, workflow triage, and professional report exports.

## Stack

- Backend: Rust, Axum, Reqwest, Scraper, SQLx
- Worker: Rust worker in `worker/`
- Frontend: Next.js 16, React 19, TypeScript
- Database: PostgreSQL
- Queue: PostgreSQL-backed scan jobs in `scan_runs`
- Optional services: Redis provisioned for future broker/rate-limit work, OWASP ZAP daemon for ZAP engine scans
- Container: Docker Compose

## What Works Now

- Same-origin HTTP crawler with max-page limits and target safety checks.
- Passive checks for headers, cookies, forms, CORS, mixed content, cache-control, info disclosure, source maps, and more.
- Authorized active checks for injection, auth bypass, JWT, GraphQL, upload, SSRF-style probes, file exposure, CORS, default creds, and other rule families.
- `rules/baseline.json` currently contains 81 rules: 39 passive and 42 active.
- Async scan jobs, worker claim/complete flow, progress log, cancellation, scan history, and stored report retrieval.
- PostgreSQL tables for engagements/jobs, scan runs, scan pages, scan findings, progress events, and audit events.
- `/customers` Jobs view: groups scans by website/customer engagement and backfills older orphan scans into jobs.
- Finding workflow fields: status, assignee, remediation notes, fixed/retest metadata.
- Request/response evidence capture for many active probes, with cookie/set-cookie redaction in evidence helpers.
- Findings page with CVSS/CWE/OWASP badges, OWASP coverage line, raw evidence inspector, filters, pagination, and report export.
- Frontend risk intelligence layer: risk score, top priorities, evidence readiness, affected URL counts, next actions, validation labels, and report export polish. See `frontend/RISK_INTELLIGENCE.md`.
- Customer-facing assessment standards: predefined testing standards, scan preflight gates, standard checklist decisions, and report-ready process evidence. See `frontend/ASSESSMENT_STANDARDS.md`.
- ISO 27001 Evidence Pack standard: creates technical vulnerability and application security evidence mapped to relevant ISO/IEC 27001:2022 Annex A control areas.
- External tool evidence catalog and report import: maps tools such as Nmap, Nikto, Nessus, Burp Suite, OpenVAS, Recon-ng, Wireshark, and restricted manual tools into standards/report evidence; stored-scan imports persist into PostgreSQL findings plus source metadata. See `frontend/EXTERNAL_TOOL_EVIDENCE.md`.
- Authenticated scans in the Chaos/rulescan engine via:
  - custom headers (`Cookie`, `Authorization`, API keys)
  - login flow automation with same-origin login URL, hidden field capture, cookies, success/failure checks
- ZAP engine support for unauthenticated ZAP spider/ascan jobs. ZAP scans reject RuleScan auth options for now instead of silently ignoring them.
- Local admin login for the frontend, internal token header between Next.js and the Rust backend, Docker health checks.

## Important Caveats

- Only run active checks on systems you are authorized to test. The API enforces `authorized=true` for active/ZAP profiles.
- Auth material is needed by the worker. `custom_headers` and `login_config` are not returned in public API responses, but they are stored server-side for queued jobs. Encrypt credential material before real multi-user production.
- ZAP does not yet apply RuleScan `customHeaders` or `login` config. Use the Chaos/rulescan engine for authenticated scans.
- `scanner.rs` is still a large monolith. Refactor into crawler/scope/http/evidence/check modules before adding many more rule families.
- Target safety blocks private/loopback/link-local/multicast targets unless `RULESCAN_ALLOW_PRIVATE_TARGETS=true`, but the next hardening step is a central scope policy used by every crawl, redirect, login, and active probe request.

## Windows Setup

Run the full Docker stack:

```powershell
docker compose up --build -d
```

Open:

```text
http://localhost:3000
```

Check service health:

```powershell
Invoke-RestMethod http://localhost:3000/api/health
Invoke-RestMethod http://localhost:5177/health
```

For local development without rebuilding containers, start only Postgres and Redis:

```powershell
docker compose up -d postgres redis
```

Run the Rust backend:

```powershell
$env:DATABASE_URL='postgres://rulescan:rulescan@127.0.0.1:15432/rulescan'
$env:REDIS_URL='redis://127.0.0.1:6379'
$env:RULESCAN_INTERNAL_TOKEN='dev-internal-token'
cargo run --manifest-path backend/Cargo.toml
```

Run the worker in another terminal:

```powershell
$env:DATABASE_URL='postgres://rulescan:rulescan@127.0.0.1:15432/rulescan'
$env:REDIS_URL='redis://127.0.0.1:6379'
$env:RULESCAN_INTERNAL_TOKEN='dev-internal-token'
cargo run --manifest-path worker/Cargo.toml
```

Run the frontend in another terminal:

```powershell
$env:RULESCAN_BACKEND_URL='http://127.0.0.1:5177'
$env:RULESCAN_INTERNAL_TOKEN='dev-internal-token'
$env:RULESCAN_ADMIN_USERNAME='admin'
$env:RULESCAN_ADMIN_PASSWORD='change-me-strong-password'
$env:RULESCAN_SESSION_SECRET='change-me-random-32-char-minimum-secret'
npm run dev:frontend
```

Open:

```text
http://localhost:3000
```

## API

Health:

```powershell
Invoke-RestMethod http://localhost:5177/api/health
Invoke-RestMethod http://localhost:5177/health
```

Create a passive scan job:

```powershell
$body = @{
  target = 'https://example.com'
  profile = 'standard'
  authorized = $false
} | ConvertTo-Json

$job = Invoke-RestMethod http://localhost:5177/api/scan-jobs -Method Post -ContentType 'application/json' -Body $body
Invoke-RestMethod "http://localhost:5177/api/scans/$($job.scanId)"
```

Create an authorized active scan:

```powershell
$body = @{
  target = 'https://example.com'
  profile = 'active'
  authorized = $true
  authorizedBy = 'Customer approval ticket SEC-123'
  scopeHosts = @('example.com')
} | ConvertTo-Json

$job = Invoke-RestMethod http://localhost:5177/api/scan-jobs -Method Post -ContentType 'application/json' -Body $body
Invoke-RestMethod "http://localhost:5177/api/scans/$($job.scanId)"
```

Authenticated scan with headers:

```powershell
$body = @{
  target = 'https://example.com'
  profile = 'active'
  authorized = $true
  customHeaders = @{
    Cookie = 'session=abc123; csrf=xyz'
    Authorization = 'Bearer eyJhbGciOi...'
  }
} | ConvertTo-Json -Depth 5

$job = Invoke-RestMethod http://localhost:5177/api/scan-jobs -Method Post -ContentType 'application/json' -Body $body
```

Authenticated scan with login flow:

```powershell
$body = @{
  target = 'https://example.com'
  profile = 'active'
  authorized = $true
  login = @{
    loginUrl = '/login'
    method = 'POST'
    usernameField = 'username'
    passwordField = 'password'
    username = 'analyst@example.com'
    password = 'replace-me'
    successUrl = '/account'
    successText = 'Logout'
    failureText = 'Invalid'
    extraFields = @{ remember = 'true' }
  }
} | ConvertTo-Json -Depth 6

$job = Invoke-RestMethod http://localhost:5177/api/scan-jobs -Method Post -ContentType 'application/json' -Body $body
```

List scans and jobs:

```powershell
Invoke-RestMethod http://localhost:5177/api/scans
Invoke-RestMethod http://localhost:5177/api/engagements
```

Cancel a queued/running scan:

```powershell
Invoke-RestMethod "http://localhost:5177/api/scans/$($job.scanId)/cancel" -Method Post
```

The legacy `/api/scan` route is kept for simple clients. It creates a job and waits briefly for small scans to complete.

Scan profiles:

- `passive`: 20 URL cap, passive checks only.
- `standard` / `quick`: 50 URL cap, passive checks only.
- `active` / `full`: 25 URL cap, Chaos active probes. Requires `authorized=true`.
- `zap` / `deep`: 150 URL cap, OWASP ZAP spider/ascan. Requires `authorized=true`.
- `custom`: no defaults; explicit `maxPages`, `activeChecks`, and `engine` drive behavior.

Explicit `maxPages`, `activeChecks`, and `engine` values override profile defaults.

## Configuration

- `DATABASE_URL`: enables PostgreSQL persistence and async scan jobs.
- `REDIS_URL`: provisioned for future broker/rate-limit work and health output.
- `RULESCAN_RULES_PATH`: path to the JSON rule file.
- `RULESCAN_INTERNAL_TOKEN`: shared token used by Next.js proxy routes to call the Rust backend.
- `RULESCAN_ADMIN_USERNAME`, `RULESCAN_ADMIN_PASSWORD`, `RULESCAN_SESSION_SECRET`: frontend admin login.
- `RULESCAN_COOKIE_SECURE`: set `true` behind HTTPS in production.
- `RULESCAN_CORS_ORIGINS`: comma-separated browser origins allowed to call the Rust API directly.
- `RULESCAN_ALLOW_PRIVATE_TARGETS`: keep `false` for public deployments; set `true` only for isolated internal labs.
- `RULESCAN_MAX_PAGES_CAP`, `RULESCAN_TIMEOUT_SECS`, `RULESCAN_MAX_BODY_BYTES`: scan guardrails.
- `RULESCAN_MAX_SCAN_SECS`, `RULESCAN_ACTIVE_RULE_TIMEOUT_SECS`, `RULESCAN_STALE_JOB_SECS`, `RULESCAN_QUEUED_JOB_STALE_SECS`: job duration and stale-job guardrails.
- `RULESCAN_WORKER_ENGINES`: comma-separated engines a worker may claim. In compose, `worker` claims `rulescan` jobs and `zap-worker` claims `zap` jobs.
- `RULESCAN_ZAP_API_URL`, `RULESCAN_ZAP_API_KEY`, `RULESCAN_ZAP_MAX_MINUTES`: optional ZAP orchestration.

## Production Worker Lanes

Scale Chaos jobs horizontally:

```powershell
docker compose up --build -d --scale worker=3
```

Keep `zap-worker` at one replica per ZAP daemon. ZAP session state is shared inside a daemon, so scaling ZAP requires separate ZAP daemon/worker pairs.

## Verification

```powershell
cargo check --manifest-path backend/Cargo.toml
cargo check --manifest-path worker/Cargo.toml
Push-Location frontend
npx tsc --noEmit
npm run build
Pop-Location
```

Optional:

```powershell
npm --prefix frontend run lint
```

## Upgrade Docs

- `ROADMAP.md`: product roadmap and priority order.
- `UPGRADE_PLAN.md`: detailed architecture notes, current state, caveats, and implementation phases.
