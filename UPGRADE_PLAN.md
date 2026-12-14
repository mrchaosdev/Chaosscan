# Chaos Upgrade Plan

> Last updated: 2026-12-13

This document is the upgrade blueprint for turning Chaos from a local-first web scanner into a serious authorized web security assessment product. Keep this file current whenever a workflow, schema, engine, or deployment assumption changes.

The target product should feel closer to a professional analyst workbench than a demo scanner: scoped targets, authenticated scans, evidence-backed findings, customer/job history, workflow triage, repeat scans, and clean reports.

## Current State

### Stack

- Backend: Rust, Axum, Reqwest, Scraper, SQLx
- Worker: Rust worker in `worker/`
- Frontend: Next.js 16, React 19, TypeScript
- Database: PostgreSQL
- Queue: PostgreSQL-backed jobs in `scan_runs`; workers claim jobs with SQL
- Optional infrastructure: Redis backs login rate-limiting (`frontend/lib/rate-limit.ts`, in-memory fallback) and is provisioned for future broker work; OWASP ZAP daemon for ZAP engine scans
- Rule pack: `rules/baseline.json`
- Docker: `compose.yaml` runs Postgres, Redis, backend, worker, ZAP, ZAP worker, frontend

### Rule Coverage

Current `rules/baseline.json`:

- 85 total rules
- 40 passive rules
- 45 active rules

Coverage includes headers, cookies, CORS, cache, mixed content, source maps, secrets/info disclosure, GraphQL, JWT, SQL/NoSQL/LDAP/command injection families, XSS, SSRF-style probes, path traversal/LFI, IDOR, mass assignment, upload probes, HTTP method/tampering probes, default creds, and other checks.

### Product Features Already In

- Async scan jobs and worker lifecycle.
- Scan profiles: `passive`, `standard`/`quick`, `active`/`full`, `zap`/`deep`, `custom`.
- Active/ZAP authorization gate with `authorized=true`.
- Scan cancellation endpoint and UI state.
- Progress event persistence in `scan_progress_events`.
- Audit events in `audit_events`.
- Stored pages in `scan_pages`.
- Stored findings in `scan_findings`.
- Finding workflow fields: workflow status, assignee, remediation notes, fixed/retest fields.
- Request/response evidence fields: `evidence_request`, `evidence_response`.
- Evidence capture for many active probes with request/response snippets and cookie/set-cookie redaction helpers.
- Authenticated Chaos/rulescan scans via:
  - custom headers (`Cookie`, `Authorization`, API keys)
  - login flow automation (`loginUrl`, method, fields, extra fields, success/failure markers, cookies)
- Login config is same-origin constrained and uses the shared reqwest cookie store.
- `ScanOptions` skips auth material during API serialization.
- ZAP engine is supported, but it rejects RuleScan auth options for now instead of silently ignoring them.
- Target safety checks block private/loopback/link-local/multicast/unsafe targets unless `RULESCAN_ALLOW_PRIVATE_TARGETS=true`.
- `/customers` Jobs view groups scans into engagements/jobs and backfills older orphan scan runs by host.
- Frontend admin login and internal backend token proxy.
- Findings page has CVSS/CWE/OWASP badges, OWASP coverage line, raw evidence inspector, filters, pagination, and export.
- Markdown/HTML report paths exist.
- Frontend-only risk intelligence exists: risk score, risk snapshot, top priorities, validation labels, and report priority actions. See `frontend/RISK_INTELLIGENCE.md`. This is not yet persisted in PostgreSQL or returned by the backend API.
- Frontend-only assessment standards exist: predefined testing standards, scan preflight gates, dashboard pass/review/fail checklist, and report checklist output. See `frontend/ASSESSMENT_STANDARDS.md`. Persist `assessment_standard_id` and standard check results before using this as a strict production audit trail.
- The standards layer includes an ISO 27001 Evidence Pack that maps scan evidence to relevant ISO/IEC 27001:2022 Annex A technical control areas. This supports audit evidence, but it does not certify ISO compliance by itself.
- External tool evidence catalog exists: common tools are mapped to standards, control hints, automation levels, risk levels, guardrails, dashboard panels, report sections, and stored-scan report imports. Nmap/Nikto/Nessus/OpenVAS/Burp/manual-line imports normalize into findings and persist to `scan_findings` plus `scan_external_evidence_sources` metadata when a stored scan is loaded; high-risk tools remain manual/restricted. See `frontend/EXTERNAL_TOOL_EVIDENCE.md`. **Nmap and Nikto now also have real tool-execution runners** — `engine: "nmap"`/`"nikto"` spawn the actual CLI as a subprocess in the worker (`backend/src/nmap.rs`, `backend/src/nikto.rs`), same authorization/scope gates as every other engine. Nessus/OpenVAS/Burp remain import-only (no free scriptable CLI for Nessus/Burp; OpenVAS deferred — would need a full sidecar platform, not a CLI).
- Self-hosted OOB (out-of-band) callback server exists: `backend/src/oob.rs`, in-memory correlation store bundled into the `backend` binary (no new service/migration). Confirms blind SSRF/XXE/command-injection findings via a real callback (`/oob/cb/{token}`, `/oob/dtd/{token}`) instead of heuristics alone — upgrades matching findings to `confidence: "high"` with real evidence, or drops them if no callback arrives. Gated by `RULESCAN_OOB_BASE_URL`; unset disables it with zero behavior change. Only reachable from targets that can reach the configured base URL (compose-network-only by default; needs a public domain in front of `backend` for real internet-facing targets).
- Structured JSON logs (`RULESCAN_LOG_FORMAT=json`), request-id propagation, per-scan tracing spans, and a hand-rolled `/metrics` Prometheus endpoint exist — see `backend/src/logging.rs`, `GET /metrics`.

### Important Files

- Backend API routes: `backend/src/api/mod.rs`, `backend/src/api/handlers.rs`
- App state/config: `backend/src/api/state.rs`, `backend/src/config.rs`
- Persistence: `backend/src/db.rs`
- Scanner: `backend/src/scanner.rs`
- ZAP orchestration: `backend/src/zap.rs`
- Worker: `worker/src/main.rs`
- Frontend main workbench: `frontend/app/page.tsx`
- Jobs UI: `frontend/app/customers/page.tsx`, `frontend/app/customers/[id]/page.tsx`
- Shared frontend types: `frontend/lib/types.ts`
- Taxonomy helpers: `frontend/lib/taxonomy.ts`
- Rules: `rules/baseline.json`
- Schema baseline: `backend/migrations/001_init.sql`

## Current API Surface

Implemented Rust API:

```text
GET    /health
GET    /api/health
GET    /api/rules
POST   /api/scan
POST   /api/scan-jobs
GET    /api/scan-jobs/{scan_id}
GET    /api/scans
GET    /api/scans/{scan_id}
POST   /api/scans/{scan_id}/cancel
POST   /api/scans/{scan_id}/external-findings
GET    /api/scans/{scan_id}/report.md
PATCH  /api/scans/{scan_id}/findings/{finding_id}
GET    /api/engagements
GET    /api/engagements/{engagement_id}
GET    /api/targets[?engagementId=]
POST   /api/targets
GET    /api/targets/{target_id}
PATCH  /api/targets/{target_id}
DELETE /api/targets/{target_id}
POST   /api/targets/{target_id}/scans
GET    /api/credential-profiles
POST   /api/credential-profiles
GET    /api/credential-profiles/{profile_id}
PATCH  /api/credential-profiles/{profile_id}
DELETE /api/credential-profiles/{profile_id}
POST   /api/credential-profiles/{profile_id}/validate
GET    /api/internal/oob/hits
GET    /metrics
ANY    /oob/cb/{token}
ANY    /oob/dtd/{token}
```

Frontend proxy routes mirror these paths and enforce frontend session auth before forwarding the internal token to the backend.

## Current Database Shape

`migrations/001_init.sql` + `002_credential_encryption.sql`, run via `sqlx::migrate!()` (tracked in `_sqlx_migrations`), are now the actual source of truth — this used to be a ~230-line ad-hoc Rust function that has been deleted; see Phase 2. Tables:

- `engagements`
- `scan_runs` (includes `custom_headers`/`login_config`/`custom_headers_enc`/`login_config_enc`)
- `scan_pages`
- `scan_findings` (includes `evidence_request`/`evidence_response`)
- `scan_external_evidence_sources`
- `scan_external_evidence_findings`
- `audit_events`
- `scan_progress_events`
- `targets` (migration `006`): saved target per job with engine/page budget/scope/auth profile
- `credential_profiles` (migration `006`): encrypted, write-only auth bundles plus non-secret display metadata and last validation result
- `scan_runs` also carries `worker_id`/`heartbeat_at`/`attempt_count` (migration `005`, worker leases) and `target_id`/`credential_profile_id` (migration `006`)

`organizations`/`projects`/`targets`/`scan_runs.target_id` no longer exist anywhere — they were in the old `001_init.sql` but no query in the codebase ever read or wrote them, so they were dropped rather than carried forward as dead schema. If Milestone 3 (target CRUD) gets built, add a real migration for them then, wired to actual queries.

## Known Caveats

### 1. Scanner Monolith — Done

`backend/src/scanner.rs` has been split into `backend/src/scanner/{crawler,passive,auth,evidence,scope}.rs` and `scanner/active/{access,api,files,injection,mod,surface,tokens,xss}.rs`. Root `scanner.rs` is now ~530 lines of pure orchestration (crawl loop, types, dedup/sort). `cargo clippy` is warning-free on the split.

### 2. Scope Policy Needs To Be Centralized

The code already has same-origin crawl behavior and target safety checks. The next upgrade is a single `ScopePolicy` used by every outgoing request:

- initial target normalization
- crawl links and forms
- login URL and success URL
- redirects
- active probe destinations
- ZAP target handoff

Definition of done:

- Every outbound URL passes through one policy.
- Policy validates scheme, host, path allow/deny rules, and resolved IP.
- Redirects are revalidated after every hop.
- Private/lab targets require an explicit config flag and audit trace.

### 3. Auth Material Storage

Auth headers and login config are necessary for queued workers. They are skipped in API serialization. **Encryption at rest is now done**: `create_scan_run` encrypts `custom_headers`/`login_config` with AES-256-GCM into new `custom_headers_enc`/`login_config_enc` columns whenever `RULESCAN_CREDENTIAL_KEY` is set (see `backend/src/crypto.rs`, `backend/src/db.rs::create_scan_run`/`claim_next_job`); rows are stored plaintext only if the key is unset, which logs a startup warning in both `backend` and `worker`. A job whose credentials can't be decrypted (missing/wrong key) is marked `failed` with a clear error instead of running unauthenticated or crashing the worker loop.

Before real multi-user production:

- ~~encrypt auth material at rest~~ — done, see above
- ~~add retention policy~~ — done: `RULESCAN_CREDENTIAL_RETENTION_DAYS`/`RULESCAN_CREDENTIAL_PURGE_INTERVAL_SECS`, `db.rs::purge_expired_credentials` nulls encrypted columns after a finished scan's retention window, `scan.credentials_purged` audit event per purge
- ~~add a `credential_profiles` table~~ — done 2026-12-13 (see Database Shape; `LoginConfig`/`ScanOptions` `Debug` output now redacts passwords and header values too)
- redact auth material from logs and evidence
- **not applicable — this is a single-admin internal tool, not multi-tenant SaaS** (confirmed with the owner; drop any remaining "multi-user" framing in this doc)

### 4. ZAP Auth Is Not Implemented

ZAP scans currently reject `customHeaders` and `login` options. That is safer than silently running unauthenticated.

Future ZAP auth options:

- configure ZAP Replacer rules for custom headers
- configure ZAP script/session auth for login flows
- or keep ZAP unauthenticated and document that Chaos/rulescan is the authenticated engine

### 5. Evidence Model Is Still Inline

Findings have `evidence_request` and `evidence_response`, but a mature product should split evidence into its own table:

```text
evidence_items
  id
  scan_id
  finding_id
  kind: request | response | screenshot | dom | log
  redaction_status
  content_type
  body_preview
  object_path
  created_at
```

Inline evidence is fine for now. Move to `evidence_items` before storing large bodies, screenshots, or browser DOM snapshots.

**2026-07-07 progress**: external report imports now persist into existing stored scans instead of living only in frontend state. `POST /api/scans/{scan_id}/external-findings` appends normalized imported findings into `scan_findings`, dedupes against existing scan findings using the same rule+URL+parameter/location identity, refreshes `scan_runs` severity counts, stores source metadata in `scan_external_evidence_sources`/`scan_external_evidence_findings` (migration `004_external_evidence_sources.sql`), and records `scan.external_findings_imported` audit details. `StoredScanReport` now returns `externalEvidenceSources`, so dashboard summaries and exports survive refresh/history navigation. The frontend proxy route is `frontend/app/api/scans/[scanId]/external-findings/route.ts`; the parser/catalog layer remains in `frontend/lib/evidence-import.ts` and `frontend/lib/external-tools.ts`. This is still evidence import, not automatic execution of Nmap/Nessus/Burp/etc.

## Upgrade Phases

### Phase 0: Repo Hygiene And Repeatable Dev - Mostly Done

Done:

- `.env.example`
- Docker Compose stack
- root npm scripts for backend/worker/frontend checks
- backend and worker cargo checks
- frontend TypeScript/build checks
- Docker health endpoints

Next:

- ~~add GitHub Actions CI~~ — done (`.github/workflows/ci.yml`); now runs `cargo clippy --all-targets -D warnings` and `cargo test` for backend/worker in addition to check/lint/build
- ~~add Docker smoke test script~~ — done, `scripts/smoke-test.sh` (`docker compose up --build`, waits on backend/frontend health, submits a real passive scan, polls for completion, tears down)
- ~~add `cargo test` suites as tests appear~~ — 30 unit tests now (crypto, scope, evidence, passive sensitive-data, cross-account access); still thin relative to rule count
- ~~remove generated artifacts from git status before first clean release branch~~ — already true; verified 2026-07-07 with `git status --ignored`, `.gitignore` already covers `node_modules/`, `.next/`, `target/`, `.env`, generated reports

Definition of done:

- One command validates backend, worker, frontend, and Docker smoke.
- CI runs on every PR.

### Phase 1: Scope And Scanner Core - High Priority

Goal: make the scanner safe and easier to extend.

Tasks:

- ~~extract `scanner/scope.rs`~~ — done
- ~~create `ScopePolicy`~~ — done
- ~~enforce scope on redirects and active probes~~ — mostly already true (redirect policy + active-probe clients share one client built with `ScopePolicy::should_follow_redirect`), but that was a literal hostname/IP string check only. **2026-07-07**: closed the real gap — a hostname that resolves to a private/loopback/link-local/multicast address only at connect time (DNS rebinding) previously slipped past the string check on both the initial request and every redirect hop. Added `ScopedResolver` (`backend/src/scanner/scope.rs`, implements `reqwest::dns::Resolve`) which resolves via `tokio::net::lookup_host` and rejects any hostname whose *resolved* addresses are all blocked; wired into both the primary and secondary-account `reqwest::Client::builder()` via `.dns_resolver(...)` in `scanner.rs`. Covers every outbound connection those clients make (initial fetch, crawl, active probes, redirects), not just the redirect hop. Unit test: `scoped_resolver_rejects_hosts_that_resolve_to_blocked_addresses`.
- ~~add URL canonicalization: remove fragments, normalize path, stable query ordering where safe~~ — done 2026-07-07. `normalize_url()` in `backend/src/scanner/crawler.rs` now strips fragments, collapses duplicate path slashes (a common artifact of naive relative-link joining), and sorts query parameters into a stable order — deliberately does *not* collapse trailing-slash variants (`/foo` vs `/foo/`), since those can legitimately be different resources and a security scan shouldn't silently skip one. Every discovery path that used to do its own ad hoc `set_fragment(None)` (sitemap locations, API schema URLs, same-origin links, embedded routes, JS asset keys, form action keys) now routes through this one function, so `visited`/`seen_assets`/`form_actions_seen`/`dedupe_urls` all dedupe on the same canonical form. Unit tests in `crawler.rs::normalize_url_tests`.
- ~~add crawl depth limit~~ — done 2026-07-07. `RULESCAN_MAX_CRAWL_DEPTH` (default 12; `backend/src/config.rs`, wired through `compose.yaml`/`.env.example`). Crawl queue in `scanner.rs` is now `VecDeque<(Url, usize)>`; seed URLs are depth 0, each followed link is `depth + 1`, links are only queued while `depth < config.max_crawl_depth`.
- ~~add per-host request budget and rate limit~~ / ~~add global request budget per scan~~ — done 2026-07-07 for the crawl/discovery phase (not active checks, which have a separate, larger probe surface). New `backend/src/scanner/budget.rs::RequestBudget` tracks a global count plus a per-host count and is consulted before every outbound crawl-phase request: page fetches (including the internal retry-on-429/5xx attempt, which previously wasn't counted against anything), robots.txt, each sitemap fetch, each OpenAPI/Swagger schema probe, and each JS asset fetch. Limit is derived per scan from `options.max_pages` (`max_pages * 6 + 32`, not a new global env var) so it scales with what the customer actually requested instead of a fixed server-wide constant. No rate-limiting/backoff beyond the existing two-attempt 429/5xx retry — a real rate limiter (delay/jitter between requests) is still open if a target proves sensitive to burst rate rather than just total volume. Unit tests in `budget.rs::tests`.
- ~~move evidence helpers into `scanner/evidence.rs`~~ — done
- ~~move login flow into `scanner/auth.rs`~~ — done

Definition of done:

- No request bypasses scope policy. — redirects/active probes now also validated at the DNS layer, not just literal hostname; crawl-phase requests are now also bounded by an explicit per-scan request budget, not just the page cap.
- Same target does not explode into duplicate URL variants. — done for the crawl phase via `normalize_url()`; trailing-slash variants are intentionally still treated as distinct (see above).
- Active probes respect scan budgets. — still share the global page cap only; the new `RequestBudget` covers crawl/discovery, not the active-checks phase.

### Phase 2: Database Migration Cleanup - High Priority — Done (reconciliation part)

Goal: make schema evolution explicit.

**Done, 2026-07-06, taking a different shape than originally planned**: rather than backfilling separate `002_progress_events_and_evidence.sql`/`003_login_config_and_auth_context.sql` files to replay history that was never actually tracked by anything, `001_init.sql` was rewritten to match the exact schema the ad-hoc Rust `Database::migrate()` had been producing (folding every `scan_progress_events`/`login_config`/`evidence_request`/etc. addition directly into the `CREATE TABLE` statements), the dead `organizations`/`projects`/`targets` tables and `scan_runs.target_id` column were dropped from the migration file (no query anywhere ever used them — they were aspirational schema from before Milestone 3 existed, not real history), and `002_credential_encryption.sql` (added earlier this session) is the first migration written against the new system. `backend/src/db.rs::migrate()` now calls `sqlx::migrate!()` (added `migrate`+`macros` features to sqlx in `Cargo.toml`) instead of ~230 lines of ad-hoc `CREATE TABLE`/`ALTER TABLE IF NOT EXISTS` code, which was deleted. Both Dockerfiles needed a `COPY backend/migrations` added (the macro embeds the `.sql` files at compile time, so the builder stage needs them in the build context — this broke the Docker build the first time and was caught by actually building it, not just `cargo check`).

Verified live (not just unit-tested): brought up a real `docker compose` stack against an **already-existing** database (46 real scan_runs rows from prior local use, created under the old ad-hoc migration code) — `sqlx::migrate!()` applied cleanly as a no-op against the existing schema, all 46 rows survived, a new scan still completed successfully. Then wiped the volume and brought up a **fresh** database — migrations created exactly the 7 real tables (no dead ones), a scan completed successfully there too.

Remaining tasks:

- add a `004_finding_lifecycle.sql` for stronger lifecycle/fingerprint fields (see target below) — not started
- add migration notes for backfill behavior — not started, low priority now that reconciliation is done

Finding lifecycle target:

```text
fingerprint
first_seen_at
last_seen_at
fixed_at
owner
status
notes
confidence_history
```

Definition of done:

- ~~A fresh database can be created from migration files alone.~~ — done, verified live
- ~~Runtime migration remains backward-compatible but does not hide new schema changes.~~ — done, verified live against a database with real pre-existing data

### Phase 3: Evidence Store V2 - High Priority

Goal: make evidence report-ready and safe.

Tasks:

- create `evidence_items`
- add redaction library tests
- redact Authorization, Cookie, Set-Cookie, CSRF tokens, common API key names
- cap text evidence length
- store large evidence externally or in compressed DB fields
- UI evidence viewer with tabs: Request, Response, DOM, Screenshot, Notes

Definition of done:

- Every high/critical active finding has useful evidence.
- No secret-bearing header is shown raw in UI/report.

### Phase 4: Authenticated Scan V2 - High Priority

Goal: make auth reusable, safer, and easier for analysts.

Current:

- ad-hoc custom headers
- one-off login flow per scan

**2026-07-07 progress**: ~~role-based scan pairs~~ — done. `ScanOptions.secondaryLogin` (same `LoginConfig` shape as the primary login) authenticates a second, independent `Client`/cookie-jar in `scan_target_with_progress`. New active check `cross_account_access_probe` (`RS-ACTIVE-CROSS-ACCOUNT-IDOR`, `check_cross_account_access` in `scanner/active/access.rs`) re-requests whatever the primary account can reach (path segments/query params that look like object IDs) with the secondary account's session — a real confirmed cross-account hit, not a heuristic guess like the existing `check_idor`'s id±1 probing. Stored with the same AES-256-GCM-at-rest treatment as the primary login (`secondary_login_config`/`secondary_login_config_enc` columns, migration `003_secondary_login.sql`). Frontend: a "Second Account" toggle under Login Flow reuses the primary login's URL/fields, asking only for a second username/password. **Verified live** with a throwaway 2-account Node test app (one endpoint with a real IDOR bug, one properly ownership-checked) run in the same Docker network: fired correctly on the vulnerable endpoint, correctly silent on the protected one. Also found and fixed a real, unrelated bug while setting up this test: `RULESCAN_ALLOW_PRIVATE_TARGETS` was documented in `.env.example`/set in `.env` but never actually passed through to any container in `compose.yaml` — silently had no effect in any Docker deployment. Fixed by adding it to backend/worker/zap-worker's `environment:` blocks.

Next:

- credential profiles per job/target
- ~~encrypted credential storage~~ — done (AES-256-GCM, see Known Caveats #3)
- login replay test before scan begins
- session freshness indicator
- support CSRF hidden fields and common JSON login APIs
- optional pre-scan "auth check URL" with expected marker

Definition of done:

- Analyst can save an auth profile, validate it, run scans, and rotate/delete it.
- Reports show "authenticated as role/user label" without exposing secrets.

### Phase 5: Jobs, Targets, And Customer Workflow - Medium Priority

Current:

- `/customers` is really a Jobs view.
- engagements group scans and dedupe findings across runs.
- old orphan scans are backfilled into jobs by host.

**2026-07-06/07 progress**: the engagement picker on the scan form (`frontend/app/page.tsx`) now lets an analyst pick an existing job from a dropdown (fetched from `/api/engagements`) instead of retyping customer/engagement name and scope hosts every time — picking one sends the real `engagementId` through to the backend (which already supported it, `handlers.rs:320-328`, but nothing in the frontend ever sent it before this). The "Run new scan" button on the job detail page now also carries `engagementId`/`customerName`/`engagementName` through its `?target=` link. This isn't full target CRUD (no dedicated target entity/scope-per-target/verification status), but it closes the concrete gap found by audit: previously reusing a "target" required retyping customer+engagement name *exactly* (typos silently created a new job). **Also done**: real job compare view — `db.rs::get_engagement_findings` now computes `comparisonStatus` ("new"/"recurring"/"fixed") for every finding relative to the engagement's most recent completed scan (only when ≥2 completed scans exist), surfaced as badges + a summary count in `customers/[id]/page.tsx`. Verified live: scanning the same target twice under one engagement showed "recurring"; scanning a different target under the same engagement showed the old target's findings as "fixed" and the new target's as "new".

Next:

- rename UI language consistently: Customers vs Jobs vs Engagements
- add target CRUD API and UI (a real target entity with its own scope/auth profile, not just an engagement matched by name)
- add target verification status
- add scope rules per target
- add recurring scan schedules
- ~~add job compare view: new, fixed, recurring findings~~ — done, see above
- add customer-level report generation

Definition of done:

- Analyst creates a target once, attaches scope/auth/profile, then runs repeat scans from that target. — partially done (can reuse an existing job via the picker; no standalone target/scope/auth profile entity yet)

### Phase 6: Browser Crawling — Done

Shipped, not a sidecar: Playwright/Chromium runs as a subprocess bundled directly
in the `worker` image (`scripts/browser-discover.mjs` for route discovery,
`scripts/dom-xss-probe.mjs` for confirmed-execution DOM XSS), invoked from
`backend/src/scanner/browser.rs::run_browser_script`. React/Vue/Angular/Next
client-side routes are discovered via `RULESCAN_BROWSER_DISCOVERY`; DOM XSS
(fragment + query-param injection, execution-confirmed only) via
`RULESCAN_DOM_XSS`. Both are timeout-bounded and graceful-degrade to a warning
if Node/Playwright is missing, rather than crashing the worker.

Not done: screenshot evidence, and browser navigation isn't yet routed through
a single `ScopePolicy` type (same-origin checks exist inline in the scripts —
see item 2 above, "Scope Policy Needs To Be Centralized").

### Phase 7: Rule Engine And Rule Tests - Medium Priority

Current:

- rules live in `rules/baseline.json`
- metadata includes severity, confidence, remediation, references
- taxonomy is inferred in `frontend/lib/taxonomy.ts`

Next:

- JSON schema validation at startup
- add explicit `cwe`, `owasp`, `tags`, `checkType`, `risk`, `evidenceTemplate`
- rule fixture tests
- rule packs: baseline, authenticated, compliance headers, API, browser
- UI rule pack toggles

Definition of done:

- Bad rule files fail startup with clear errors.
- Important rules have fixtures.
- Taxonomy metadata comes from rules, not frontend inference.

### Phase 8: Queue And Scale - Medium Priority

Current:

- Postgres queue is enough for small deployments.
- Redis is provisioned but not the broker.

Next:

- ~~worker heartbeat~~ — done 2026-12-13: each claim starts a lease (`worker_id`, `heartbeat_at`); the worker renews it every `RULESCAN_WORKER_HEARTBEAT_SECS` independently of scan progress, so a long quiet phase no longer looks stale. A worker that loses its lease stops and writes nothing (checked again right before persisting results).
- ~~retry with backoff~~ — done: `Database::recover_lost_jobs` requeues jobs whose heartbeat is older than `RULESCAN_WORKER_HEARTBEAT_STALE_SECS`; database errors in the worker loop back off exponentially (1s→30s) instead of exiting the process; the worker also retries its initial connection.
- ~~dead-letter state~~ — done as `failed` with an explicit "giving up (dead-lettered)" message once `RULESCAN_JOB_MAX_ATTEMPTS` claims are used. Only lost workers are retried; scan errors/timeouts are final.
- graceful shutdown: SIGTERM/Ctrl+C hands the running job back to the queue without spending an attempt (`release_job`). The SQL path is integration-tested; the Unix SIGTERM handler itself has not been exercised live yet (verification ran on Windows).
- cancel token checked between long active probes
- queue latency metrics
- optional Redis/RabbitMQ broker when throughput demands it

Definition of done:

- Killing a worker mid-scan recovers according to policy.
- Multiple workers do not claim the same job.
- Cancel stops quickly and records a clear terminal state.

### Phase 9: Reporting V2 - Medium Priority

Current:

- markdown/HTML export exists
- findings include remediation and references
- active scan note exists

**2026-07-06/07 progress**: `StoredScanReport` (backend) gained `scope_hosts`/`authorized` fields (were tracked in `scan_runs` but never returned to the frontend). The HTML report (`renderHtmlReport` in `page.tsx`), the frontend Markdown export (`renderMarkdownReport`), and the backend `/api/scans/{id}/report.md` (`render_markdown_report` in `handlers.rs`) all gained a **Scope & Methodology** section (customer/engagement/authorized-by/scope hosts/authorization confirmation/engine+active-checks+page-cap summary) and an **Evidence Appendix** section listing `evidenceRequest`/`evidenceResponse` per finding — these fields already existed in the data model but were never included in any exported report before this. Verified live against a real report.md export.

Next:

- report templates per audience: executive, technical, retest (still one shared template, just richer now)
- ~~scope/methodology section~~ — done, see above
- auth context section — partially covered by the scope section's authorization line; no dedicated "authenticated as role/user" summary yet (Phase 4 territory)
- ~~evidence appendix~~ — done, see above
- finding lifecycle summary — partially covered by the new comparisonStatus (new/recurring/fixed) work in Phase 5, not yet in the exported report itself
- PDF export pipeline — still print-to-PDF via the browser, no dedicated pipeline
- customer branding
- report versioning in database

Definition of done:

- A report can be sent to a customer with minimal manual editing. — closer: scope/methodology and evidence are no longer missing, but still one template for all audiences.

### Phase 10: Observability And Operations - Medium Priority — Mostly Done (2026-07-09)

Tasks:

- ~~structured JSON logs~~ — done: `RULESCAN_LOG_FORMAT=json`, shared init in `backend/src/logging.rs`, used by both `backend` and `worker` binaries.
- ~~request id / scan id trace fields~~ — done: `x-request-id` set/propagated via `tower_http::request_id` in `backend/src/api/mod.rs`, attached to every HTTP request's tracing span; worker wraps each job's entire scan future in a `scan_id`-tagged span (`worker/src/main.rs`) so nested `scanner.rs` logs inherit it without threading the id through every function.
- ~~`/metrics` endpoint protected internally~~ — done: `GET /metrics`, Prometheus text format, mounted under `api_routes` (same `X-Rulescan-Internal-Token` gate as everything else).
- **metrics: scans by status, findings by severity** — done (`rulescan_scans_total{status}`, `rulescan_findings_total{severity}`). **Not done**: queue latency, worker active jobs, request duration histograms — would need either a metrics crate (`metrics`+`metrics-exporter-prometheus`) or hand-rolled histogram buckets; the current hand-rolled two-gauge approach doesn't scale to that without becoming its own mini-framework.
- ~~Postgres backup/restore docs~~ — done, see README's "Observability & Operations" section (`pg_dump`/`pg_restore` commands, what to back up, a note that an untested restore path isn't a real backup).
- ~~retention policies for evidence/report/audit records~~ — **credential** retention is done (`RULESCAN_CREDENTIAL_RETENTION_DAYS`, `db.rs::purge_expired_credentials`, run periodically from the worker loop). Evidence/report/audit-record retention (as opposed to credential retention specifically) is still open — those are lower-sensitivity than live login credentials, so this was judged the higher-priority half to ship first.

Definition of done:

- A failed scan can be debugged from logs and scan events. — **met**: `scan_id`-tagged spans plus `request_id` cover both the HTTP and worker sides.
- Health fails clearly when DB/backend dependencies are broken. — already met pre-existing (`/health` reflects DB connectivity).

## Security Guardrails

Keep these rules strict:

- active scans require explicit authorization
- private/internal target scans require `RULESCAN_ALLOW_PRIVATE_TARGETS=true`
- do not add destructive payloads
- do not add uncontrolled brute force
- do not log secrets
- do not show raw credentials in reports
- validate scope on every outbound request
- add tests before expanding active probe volume

## Product Quality Bar

Before calling Chaos "client-ready":

- scope policy is centralized
- credentials are encrypted or short-lived
- high/critical findings have redacted evidence
- report export has scope/methodology/evidence
- jobs/targets workflow is clear
- CI is green
- Docker smoke test is documented and repeatable
- ~~basic observability exists~~ — done, see Phase 10

## Suggested Next Sprint

1. ~~Reconcile SQL migrations with runtime schema changes.~~ — done, see Phase 2.
2. ~~Extract `ScopePolicy` and route all outbound URLs through it.~~ — done
3. ~~Add unit tests for target safety, scope matching, redaction~~ — done (scope.rs, evidence.rs). Login config validation itself was already implemented in `auth.rs` (non-empty fields, GET/POST-only method, same-origin `loginUrl`/`successUrl`) — it just had no dedicated test fixtures; still open as a test-coverage gap, not a missing-feature gap.
4. ~~Move evidence formatting/redaction into `scanner/evidence.rs`.~~ — done
5. ~~Add credential encryption design and migration draft.~~ — done (AES-256-GCM at rest; `credential_profiles` table/rotation/retention still open)
6. Add Jobs/Targets naming cleanup in UI.
7. ~~Add GitHub Actions CI.~~ — done, see Phase 0.
8. ~~Smoke-test the credential encryption path against a live `docker compose up`.~~ — done: full stack built and ran via `scripts/smoke-test.sh`; a scan with `login`+`customHeaders` set confirmed `custom_headers_enc`/`login_config_enc` hold ciphertext, the legacy plaintext columns are empty, the plaintext secrets appear nowhere in the row, and the worker log shows it decrypted and actually used the credentials (attempted the real login POST, failed only because the test target has no login endpoint).

## Verification Commands

Run before merging large changes:

```powershell
cargo fmt --manifest-path backend/Cargo.toml
cargo fmt --manifest-path worker/Cargo.toml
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
docker compose up --build -d
Invoke-RestMethod http://localhost:3000/api/health
Invoke-RestMethod http://localhost:5177/health
```
