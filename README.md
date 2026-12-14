# Chaos

Chaos is a local-first web security assessment workbench for authorized web application testing. It combines a Rust/Axum backend, a Rust worker, PostgreSQL persistence, a Next.js frontend, a JSON rule pack, and optional OWASP ZAP orchestration.

The goal is not to clone Acunetix one-to-one. The goal is a practical analyst workbench: scoped scans, background jobs, authenticated testing, evidence-backed findings, customer/job history, workflow triage, and professional report exports.

## Stack

- Backend: Rust, Axum, Reqwest, Scraper, SQLx
- Worker: Rust worker in `worker/`
- Frontend: Next.js 16, React 19, TypeScript
- Database: PostgreSQL
- Queue: PostgreSQL-backed scan jobs in `scan_runs`
- Optional services: Redis backs login rate-limiting (`frontend/lib/rate-limit.ts`, falls back to in-memory if unavailable) and is provisioned for future broker work, OWASP ZAP daemon for ZAP engine scans
- Container: Docker Compose

## What Works Now

- Same-origin HTTP crawler with max-page limits, target safety checks, sitemap/robots/OpenAPI discovery, form-action crawling, embedded JavaScript/API route mining, and optional Playwright browser-assisted discovery for deep Chaos scans.
- Passive checks for headers, cookies, forms, CORS, mixed content, cache-control, info disclosure, source maps, and more.
- Authorized active checks for injection, auth bypass, JWT, GraphQL, OpenAPI/Swagger exposure, upload, SSRF-style probes, file exposure, CORS, default creds, and other rule families.
- Headless-browser **DOM-based XSS** detection (worker engine): renders candidate URLs in Chromium, injects execution payloads into the URL fragment and query params, and confirms only payloads that actually execute JS — covering DOM sinks (and fragment-sourced XSS) the in-band checks can't reach. See `RULESCAN_DOM_XSS` under Configuration.
- Headless-browser **runtime signal capture** (worker engine): renders candidate URLs and captures console output, actual `localStorage`/`sessionStorage` values, and same-origin XHR/fetch JSON response bodies — content a plain HTTP crawl never sees (secrets/JWTs only assigned once client JS runs, API responses returning fields the UI never renders). Feeds the existing secret/JWT-storage rules with a new, more accurate source. See `RULESCAN_RUNTIME_SIGNALS` under Configuration.
- `rules/baseline.json` currently contains 85 rules: 40 passive and 45 active.
- Async scan jobs, worker claim/complete flow, progress log, cancellation, scan history, and stored report retrieval.
- PostgreSQL tables for engagements/jobs, scan runs, scan pages, scan findings, progress events, and audit events.
- `/customers` Jobs view: groups scans by website/customer engagement and backfills older orphan scans into jobs.
- Finding workflow fields: status, assignee, remediation notes, fixed/retest metadata.
- Request/response evidence capture for many active probes, with cookie/set-cookie redaction in evidence helpers.
- Findings page with CVSS/CWE/OWASP badges, OWASP coverage line, raw evidence inspector, filters, pagination, and report export.
- Frontend risk intelligence layer: risk score, top priorities, evidence readiness, affected URL counts, next actions, validation labels, and report export polish. See `frontend/RISK_INTELLIGENCE.md`.
- Customer-facing assessment standards: predefined testing standards, scan preflight gates, standard checklist decisions, and report-ready process evidence. See `frontend/ASSESSMENT_STANDARDS.md`.
- ISO 27001 Evidence Pack standard: creates technical vulnerability and application security evidence mapped to relevant ISO/IEC 27001:2022 Annex A control areas.
- Nmap and Nikto engines: launched directly from the scan button (`engine: "nmap"` / `"nikto"`), run as subprocesses inside the worker, and produce stored findings the same as the Chaos/ZAP engines — no manual report upload needed for these two.
- External report import: the UI panel was removed on 2026-07-10 (nobody on the team uploads third-party reports). The backend endpoint `POST /api/scans/{scan_id}/external-findings` still exists and older imported evidence still renders in reports. See `frontend/EXTERNAL_TOOL_EVIDENCE.md`.
- **Targets** (`/targets`): save a website/API inside a job once, with its engine, page budget, scope and auth profile, then rescan it in one click. Each target shows its last scan. Active scans still ask for authorization on every launch; that confirmation is never stored.
- **Auth profiles** (`/profiles`): reusable, named credential bundles (auth headers, a login flow, an optional second account for cross-account IDOR checks), AES-256-GCM encrypted and write-only (the API never returns a header value or password). "Check" signs in against a URL with the same scoped client and login flow a scan uses and records whether it worked. A profile can be bound to one job so it can't be used against another customer's site. Pick one on the scan form or attach it to a target.
- Reliable job queue: each running job is leased to one worker, which renews a heartbeat. If a worker dies (crash, OOM, `kill -9`), another worker requeues the job after `RULESCAN_WORKER_HEARTBEAT_STALE_SECS` and retries it up to `RULESCAN_JOB_MAX_ATTEMPTS` times before failing it as dead-lettered. On SIGTERM a worker hands its job straight back to the queue. A database outage makes workers back off and retry instead of exiting.
- Authenticated scans in the Chaos/rulescan engine via:
  - custom headers (`Cookie`, `Authorization`, API keys)
  - login flow automation with same-origin login URL, hidden field capture, cookies, success/failure checks
- ZAP engine support for unauthenticated ZAP spider/ascan jobs. ZAP scans reject RuleScan auth options for now instead of silently ignoring them.
- Local admin login for the frontend, internal token header between Next.js and the Rust backend, Docker health checks.

## Important Caveats

- Only run active checks on systems you are authorized to test. The API enforces `authorized=true` for active/ZAP profiles.
- Auth material is needed by the worker. `custom_headers` and `login_config` are not returned in public API responses, and are AES-256-GCM encrypted at rest when `RULESCAN_CREDENTIAL_KEY` is set (see `RULESCAN_CREDENTIAL_RETENTION_DAYS` below for automatic purge after a scan closes out).
- ZAP does not yet apply RuleScan `customHeaders` or `login` config. Use the Chaos/rulescan engine for authenticated scans.
- Browser-assisted discovery is best-effort and optional. It requires Node.js plus Playwright/Chromium on the backend or worker host; without that, Deep DAST falls back to the HTTP crawler and JS route mining.
- Target safety blocks private/loopback/link-local/multicast targets unless `RULESCAN_ALLOW_PRIVATE_TARGETS=true`. Every outbound scan request (crawl, redirects, login, active probes, auth-profile checks) goes through one `ScopePolicy` (`backend/src/scanner/scope.rs`), including a DNS resolver that refuses hosts resolving to blocked addresses.
- Auth profiles require `RULESCAN_CREDENTIAL_KEY`: unlike per-scan credentials, which are purged after the retention window, a profile is kept until deleted, so it is never stored in plaintext. Changing or losing the key makes existing profiles undecryptable (scans using them fail with a clear error); re-enter them.
- Only lost workers are retried. A scan that errors, times out, fails to log in, or is canceled is final.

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

Optional browser-assisted discovery for Deep DAST:

```powershell
npm install --save-dev playwright
npx playwright install chromium
$env:RULESCAN_BROWSER_DISCOVERY='true'
$env:RULESCAN_BROWSER_DISCOVERY_SCRIPT='scripts/browser-discover.mjs'
```

Optional out-of-band callback confirmation for blind SSRF/XXE/command injection (`backend` serves the receiver itself, so no extra service is needed — only works against targets that can reach back to `127.0.0.1:5177`, e.g. a throwaway test app on the same machine):

```powershell
$env:RULESCAN_OOB_BASE_URL='http://127.0.0.1:5177'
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

Save credentials once as an auth profile, check them, and scan with them (needs `RULESCAN_CREDENTIAL_KEY`):

```powershell
$profileBody = @{
  name = 'Staging admin'
  credentials = @{
    login = @{ loginUrl = '/login'; username = 'analyst@example.com'; password = 'replace-me'; successUrl = '/account' }
  }
} | ConvertTo-Json -Depth 6
$profile = Invoke-RestMethod http://localhost:5177/api/credential-profiles -Method Post -ContentType 'application/json' -Body $profileBody

# Signs in for real and records the result on the profile.
Invoke-RestMethod "http://localhost:5177/api/credential-profiles/$($profile.id)/validate" -Method Post -ContentType 'application/json' -Body (@{ target = 'https://example.com' } | ConvertTo-Json)

# Any scan request can use it instead of inline customHeaders/login.
$body = @{ target = 'https://example.com'; profile = 'standard'; credentialProfileId = $profile.id } | ConvertTo-Json
Invoke-RestMethod http://localhost:5177/api/scan-jobs -Method Post -ContentType 'application/json' -Body $body
```

Save a target and rescan it with its stored settings:

```powershell
$targetBody = @{
  baseUrl = 'https://example.com'
  customerName = 'Example Corp'      # or engagementId = '<existing job id>'
  maxPages = 50
  credentialProfileId = $profile.id
} | ConvertTo-Json
$target = Invoke-RestMethod http://localhost:5177/api/targets -Method Post -ContentType 'application/json' -Body $targetBody

# authorized = $true is required (per launch) when the target has activeChecks or a ZAP/Nmap/Nikto engine.
Invoke-RestMethod "http://localhost:5177/api/targets/$($target.id)/scans" -Method Post -ContentType 'application/json' -Body '{}'
```

Targets and profiles also support `GET`/`PATCH`/`DELETE` on `/api/targets/{id}` and `/api/credential-profiles/{id}`; `GET /api/targets?engagementId=...` filters by job.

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
- `deep-chaos` / `deep-dast`: 150 URL cap, Chaos active probes plus broader route discovery. When Playwright is available, it also renders initial pages and feeds same-origin SPA/network routes back into the Chaos crawler. Requires `authorized=true`.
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
- `RULESCAN_MAX_SCAN_SECS`, `RULESCAN_ACTIVE_RULE_TIMEOUT_SECS`, `RULESCAN_QUEUED_JOB_STALE_SECS`: job duration guardrails. `RULESCAN_STALE_JOB_SECS` only applies to jobs claimed by a worker build older than the lease system (no heartbeat).
- `RULESCAN_WORKER_HEARTBEAT_SECS` (default `15`), `RULESCAN_WORKER_HEARTBEAT_STALE_SECS` (default `120`), `RULESCAN_JOB_MAX_ATTEMPTS` (default `3`): worker leases. A running job whose heartbeat is older than the stale window is requeued, up to the attempt limit, then failed as dead-lettered. Keep the stale window several heartbeats long; `1` attempt disables retries.
- `RULESCAN_BROWSER_DISCOVERY`: enables best-effort Playwright discovery for deep Chaos scans. Defaults to `true` for local processes and `false` in `compose.yaml` unless explicitly enabled.
- `RULESCAN_BROWSER_DISCOVERY_COMMAND`, `RULESCAN_BROWSER_DISCOVERY_SCRIPT`: command and script used for browser discovery. Defaults to `node` and `scripts/browser-discover.mjs`.
- `RULESCAN_BROWSER_DISCOVERY_TIMEOUT_SECS`, `RULESCAN_BROWSER_DISCOVERY_MAX_PAGES`, `RULESCAN_BROWSER_DISCOVERY_MAX_URLS`, `RULESCAN_BROWSER_DISCOVERY_MIN_SCAN_PAGES`: browser discovery guardrails.
- `RULESCAN_DOM_XSS`: headless-browser DOM-based XSS detection — renders each candidate URL in Chromium with an execution payload injected into the URL fragment (`#…`) and each query parameter, and reports **only** payloads that actually execute JS (zero false positives). Catches DOM sinks (`innerHTML`/`document.write`/`eval`/`location.hash` parsing) the in-band reflected/stored XSS checks can't see — especially fragment-sourced XSS the server never receives. Runs in the **worker** (whose Docker image bundles Node + Playwright + Chromium); the backend image doesn't, so it's off there. Reuses `RULESCAN_BROWSER_DISCOVERY_COMMAND` for the `node` binary. Defaults to `true` for the worker.
- `RULESCAN_DOM_XSS_TIMEOUT_SECS` (default `60`), `RULESCAN_DOM_XSS_MAX_URLS` (default `15`), `RULESCAN_DOM_XSS_SCRIPT` (default `scripts/dom-xss-probe.mjs`): DOM XSS budget/guardrails. The timeout is the real added-scan-time bound; a browser pass that hits it stops early and reports what it found.
- `RULESCAN_RUNTIME_SIGNALS`: headless-browser runtime signal capture — renders each candidate URL, listens for console output, reads actual `localStorage`/`sessionStorage` values after the page settles, and captures same-origin XHR/fetch JSON response bodies. Everything captured is checked against the same secret-pattern (`RS-PASSIVE-SENSITIVE-DATA`) and JWT-shape (`RS-PASSIVE-JWT-IN-STORAGE`) logic the HTML/JS-bundle checks already use — this just gives them a source a plain HTTP crawl can't reach (a token only ever assigned at runtime, an API response with fields the UI never renders). Same worker-only requirement as DOM XSS. Defaults to `true` for the worker.
- `RULESCAN_RUNTIME_SIGNALS_TIMEOUT_SECS` (default `45`), `RULESCAN_RUNTIME_SIGNALS_MAX_URLS` (default `8`), `RULESCAN_RUNTIME_SIGNALS_SCRIPT` (default `scripts/browser-runtime-signals-probe.mjs`): runtime signals budget/guardrails.
- `RULESCAN_WORKER_ENGINES`: comma-separated engines a worker may claim. In compose, `worker` claims `rulescan` jobs and `zap-worker` claims `zap` jobs.
- `RULESCAN_ZAP_API_URL`, `RULESCAN_ZAP_API_KEY`, `RULESCAN_ZAP_MAX_MINUTES`: optional ZAP orchestration.
- `RULESCAN_OOB_BASE_URL`: self-hosted out-of-band listener for confirmed (not just heuristic) blind SSRF/XXE/command-injection detection. `backend` serves the receiver itself at `/oob/cb/{token}` and `/oob/dtd/{token}` (public, unauthenticated — targets call back here) plus `/api/internal/oob/hits` (internal-token-protected — the scanner queries this). Unset disables the OOB probe variants entirely; existing in-band-only detection is unaffected either way. Must be reachable from whatever you *scan*, not just from the scanner: the compose default (`http://backend:5177`) only works against targets on the same docker network (e.g. a throwaway test app service). Point it at a real public URL once you put a domain in front of `backend` to use this against internet-facing targets — no code changes needed, just this one env var.
- `RULESCAN_OOB_WAIT_SECS`: how long a scan waits after active checks finish for a pending OOB callback before giving up on it (default `5`). Bounds added scan latency; a callback that arrives after this window is simply missed, not a crash.
- `RULESCAN_CREDENTIAL_RETENTION_DAYS`: how long a finished scan keeps its encrypted (or plaintext, if `RULESCAN_CREDENTIAL_KEY` is unset) login/header credentials before the worker nulls them out. Default `90`. `0` disables the purge and keeps credentials forever — not recommended once real client secrets are involved.
- `RULESCAN_CREDENTIAL_PURGE_INTERVAL_SECS`: how often the worker checks for credentials past their retention window (default `3600`). Deliberately separate from `RULESCAN_WORKER_POLL_SECS`, which can run many times a second under load.
- `RULESCAN_LOG_FORMAT`: set to `json` for structured, one-object-per-line logs (log-aggregator/`jq` friendly). Any other value (or unset) keeps human-readable text, the better default for local development.

## Observability & Operations

- **Structured logs**: set `RULESCAN_LOG_FORMAT=json` on `backend`/`worker` (both already read it the same way via `backend/src/logging.rs`). Every HTTP request gets an `x-request-id` (generated if the caller doesn't send one, echoed back in the response) attached to its tracing span, so all log lines for one request can be grepped/filtered together. Every scan job gets a `scan_id` span in the worker that covers the *entire* scan — including logs emitted deep inside the crawler/active-check internals, which don't otherwise know about the database scan id.
- **`/metrics`**: Prometheus text-exposition format, internal-token-protected like the rest of `/api/*`. Exposes `rulescan_scans_total{status="queued|running|completed|failed|canceled"}` and `rulescan_findings_total{severity="critical|high|medium|low|info"}` as gauges. Scrape it the same way you'd call any other internal endpoint (`X-Rulescan-Internal-Token` header).
- **Backup**: the only state that matters is the `postgres-data` Docker volume (everything — engagements, scan runs, findings, encrypted credentials, audit log) and your `.env` (specifically `RULESCAN_CREDENTIAL_KEY` — losing it makes every encrypted credential column permanently undecryptable, which fails those specific jobs loudly rather than silently, per `claim_next_job`, but still unrecoverable).
  ```powershell
  # Backup (run from the host; adjust container name if you changed the project name)
  docker exec newfolder-postgres-1 pg_dump -U rulescan -d rulescan --format=custom --file=/tmp/rulescan.dump
  docker cp newfolder-postgres-1:/tmp/rulescan.dump ./backups/rulescan-$(Get-Date -Format yyyyMMdd-HHmmss).dump

  # Restore into a fresh (or emptied) database
  docker cp ./backups/rulescan-20260709-120000.dump newfolder-postgres-1:/tmp/restore.dump
  docker exec newfolder-postgres-1 pg_restore -U rulescan -d rulescan --clean --if-exists /tmp/restore.dump
  ```
  Restoring runs `sqlx::migrate!()` again on next `backend`/`worker` startup — safe, every migration is `IF NOT EXISTS`/idempotent. Test the restore path periodically against a scratch database, not just in theory: `docker compose down -v` deletes the volume irreversibly (see the note in this repo's own history where that happened mid-verification), so a backup you've never restored is not a backup you can trust.
- **Credential retention**: see `RULESCAN_CREDENTIAL_RETENTION_DAYS` above — this is the operational half of the encryption-at-rest work; encryption alone doesn't bound how long client secrets sit in the database.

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
cargo test --manifest-path backend/Cargo.toml
cargo test --manifest-path worker/Cargo.toml
Push-Location frontend
npx tsc --noEmit
npm run build
Pop-Location
```

Optional:

```powershell
npm --prefix frontend run lint
```

`backend/tests/db_integration.rs` exercises the SQL behind job leases, lost-worker recovery, credential profiles and targets against a real PostgreSQL. It skips itself unless `TEST_DATABASE_URL` points at a database it may write to (CI provides one):

```powershell
docker run --rm -d --name chaos-test-pg -p 55432:5432 -e POSTGRES_PASSWORD=test -e POSTGRES_DB=chaos_test postgres:16-alpine
$env:TEST_DATABASE_URL = 'postgres://postgres:test@localhost:55432/chaos_test'
cargo test --manifest-path backend/Cargo.toml --test db_integration
```

## Upgrade Docs

- `ROADMAP.md`: product roadmap and priority order.
- `UPGRADE_PLAN.md`: detailed architecture notes, current state, caveats, and implementation phases.
