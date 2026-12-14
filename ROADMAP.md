# Chaos Roadmap

> Last updated: 2026-12-13

This is the product roadmap. For deeper architecture details, see `UPGRADE_PLAN.md`.

## Current Version Snapshot

Chaos is currently a working local-first web security assessment workbench:

- Rust/Axum backend
- Rust worker
- Next.js 16 frontend
- PostgreSQL persistence
- PostgreSQL-backed job queue
- Docker Compose deployment
- 85 baseline rules (verified 2026-07-09; check current count with `rules/baseline.json` if this has drifted since)
- Authenticated scans in the Chaos/rulescan engine
- Optional OWASP ZAP engine for unauthenticated ZAP spider/ascan
- Nmap and Nikto engines — real subprocess scans launched from the scan button (`engine: "nmap"`/`"nikto"`), not just report import
- Jobs/Customers view for repeat scans and deduplicated findings
- Evidence-backed findings with workflow fields
- CVSS/CWE/OWASP badges and OWASP coverage line

## What Is Stable Enough To Build On

- Passive scans and standard scans
- Authorized active scans with `authorized=true`
- Background worker flow
- Stored scan history
- Finding inspector and workflow updates
- Request/response evidence for many active probes
- Custom headers and login-flow auth for rulescan engine
- Jobs view grouping scans by website/customer engagement
- Docker local stack

## Product Gaps To Close Before "Client-Ready"

| Priority | Gap | Why it matters |
|---|---|---|
| P0 | Central `ScopePolicy` | Every request, redirect, login, and probe must share one scope decision path. — **Done** (`backend/src/scanner/scope.rs`). |
| P0 | Migration cleanup | Runtime schema changes must become explicit SQL migrations. — **Done**: `migrations/001_init.sql`/`002_credential_encryption.sql` are now the real, `sqlx::migrate!()`-tracked source of truth (was previously ~230 lines of dead ad-hoc Rust `CREATE TABLE`/`ALTER TABLE` code that ran on every boot; the `.sql` files were unused documentation that had drifted, including three tables — `organizations`/`projects`/`targets` — no query anywhere ever touched). Verified live against both a fresh database and an already-migrated one with real data. |
| P0 | Credential encryption | Authenticated scans store worker credentials server-side today. — **Done for storage, verified live** (AES-256-GCM via `RULESCAN_CREDENTIAL_KEY`, see `backend/src/crypto.rs`; confirmed via `scripts/smoke-test.sh` against a real `docker compose up` that ciphertext lands in `custom_headers_enc`/`login_config_enc`, plaintext columns stay empty, and the worker actually decrypts and uses the credentials). `credential_profiles` table, rotation, and retention policy still open. |
| P0 | Redaction tests | Evidence is only valuable if it cannot leak secrets. — **Done for the current design**: `scanner/evidence.rs` response-header capture is an allowlist (not a blocklist), so Authorization/WWW-Authenticate/custom auth headers can't leak by construction, and request evidence never includes headers at all; regression tests now pin both invariants down. Still open if evidence ever grows to include request headers or a wider response-header set — re-audit at that point. |
| P1 | Report V2 | Client-ready report needs scope, methodology, evidence appendix, and branding. |
| P1 | Target CRUD | Analysts should manage targets once instead of typing URLs repeatedly. — **Done 2026-12-13**: `targets` table (migration `006`), `/api/targets` CRUD + `POST /api/targets/{id}/scans`, `/targets` page. Verified live: target with an auth profile launched an authenticated scan that crawled the logged-in area. |
| P1 | Finding fingerprint lifecycle | New/fixed/regressed findings across repeat scans. |
| P1 | CI and smoke tests | Needed before serious releases. — CI now runs clippy (`-D warnings`) and `cargo test` in addition to check/lint/build; Docker smoke test still open. |
| P2 | Browser crawler | Needed for SPA/JS-heavy apps. |
| P2 | ZAP authenticated mode | Needed if ZAP should scan behind login. |
| P2 | Scheduling | Needed for recurring customer scans. |

## Near-Term Roadmap

### Milestone 1: Safety And Schema

Goal: make the scanner safer and the database more auditable.

- Extract `ScopePolicy` from `scanner.rs`.
- Route crawl links, redirects, login URLs, and active probes through `ScopePolicy`.
- Add unit tests for target safety and scope matching.
- Move runtime schema changes into SQL migrations:
  - progress events
  - login config
  - evidence request/response
  - finding lifecycle fields
- Add redaction unit tests for cookies, auth headers, API keys, CSRF tokens.

Exit criteria:

- Fresh DB can be built from migrations.
- Scope tests pass.
- Active scans cannot accidentally leave scope.

### Milestone 2: Evidence And Reports

Goal: produce reports that can be sent to customers with minimal manual cleanup.

- Create `evidence_items` table.
- Move large evidence out of inline finding fields.
- Add full evidence viewer in UI.
- Add report templates:
  - executive summary
  - technical findings
  - retest report
- Add methodology/scope/auth-context sections.
- Add PDF export path.

Exit criteria:

- High/critical findings have useful redacted evidence.
- Report includes scope, methodology, severity summary, findings, and appendix.

### Milestone 3: Targets And Customer Workflow

Goal: make Chaos feel like a real assessment workspace.

- ~~Add target CRUD API.~~ — done 2026-12-13
- ~~Add target list/detail UI.~~ — done (`/targets`, filterable by job, linked from the job page)
- ~~Add scope rules per target.~~ — done (per-target `scopeHosts`, validated with the same rules as a scan)
- ~~Add credential profile attachment per target/job.~~ — done (target → profile; a profile can be bound to one job)
- Add scan comparison:
  - new findings
  - fixed findings
  - recurring findings
- Clarify naming: Jobs vs Customers vs Engagements.

Exit criteria:

- Analyst creates a target once, then runs repeat scans from it.
- Repeat scan clearly shows what changed.

### Milestone 4: Authenticated Scan V2

Goal: make authenticated testing reusable and safer.

- ~~Add encrypted credential profiles.~~ — done 2026-12-13: `credential_profiles` (migration `006`), write-only secrets, AES-256-GCM, requires `RULESCAN_CREDENTIAL_KEY`. Rotation = replace credentials via `PATCH`.
- ~~Add auth validation before scan starts.~~ — done as an explicit "Check" (`POST /api/credential-profiles/{id}/validate`) that signs in with the scanner's own scoped client and stores the result. Not yet run automatically before every scan.
- Add session freshness checks.
- Support common JSON login flows.
- Add "auth check URL" and expected marker.
- ~~Add two-user scan mode for IDOR/horizontal authorization checks.~~ — done 2026-07-07: `secondaryLogin` + `RS-ACTIVE-CROSS-ACCOUNT-IDOR`, verified live against a real 2-account IDOR test app.

Exit criteria:

- Analyst can save, validate, use, rotate, and delete auth profiles.
- Reports mention auth role/user label without exposing secrets.

### Milestone 5: Browser Crawling

Goal: cover modern JS-heavy apps.

- Add Playwright sidecar or browser worker.
- Add `crawlMode`: `http`, `browser`, `hybrid`.
- Capture discovered routes, network requests, forms, console errors.
- Optional screenshot evidence.
- Enforce `ScopePolicy` for browser navigation.

Exit criteria:

- React/Vue/Angular/Next client-rendered routes are discovered.
- Browser timeout/failure does not crash scan jobs.

### Milestone 6: Operations And Scale

Goal: run Chaos reliably for multiple customers.

- Add GitHub Actions CI.
- Add Docker smoke test.
- Add structured logs.
- Add request id / scan id tracing.
- Add `/metrics` endpoint.
- ~~Add worker heartbeat.~~ — done 2026-12-13: per-job leases (`worker_id`, `heartbeat_at`, migration `005`).
- ~~Add retry/backoff/dead-letter states.~~ — done: lost workers' jobs are requeued up to `RULESCAN_JOB_MAX_ATTEMPTS` then dead-lettered; DB errors back off instead of killing the worker; SIGTERM releases the job. Verified live by hard-killing a worker mid-scan and by stopping PostgreSQL under an idle worker.
- Add retention settings for evidence, reports, audit logs.

Exit criteria:

- Failed scans are debuggable.
- Workers recover safely.
- Deployments have health, logs, metrics, and backups.

## Rule Coverage Roadmap

### Expand Soon

- ~~Sensitive data detection in API responses.~~ — done 2026-07-07: `RS-PASSIVE-SENSITIVE-DATA` (`check_sensitive_data_exposure` in `scanner/passive.rs`) flags AWS access key IDs, PEM private key blocks, credentialed DB connection strings (high confidence), and generic API-key/secret-looking assignments (medium confidence, since that pattern can match legitimately-public keys). 6 unit tests cover true/false positives; not yet exercised against a real live target with a real matching pattern (only unit-tested).
- Stronger CSP analysis.
- WebSocket origin/message checks.
- More GraphQL authorization probes.
- More JWT validation edge cases.
- Better upload polyglot handling.
- More cloud metadata SSRF signatures.

### Needs Infrastructure First

- ~~Blind SSRF / blind XXE / blind command injection require an OOB callback service.~~ — done 2026-07-08: self-hosted OOB callback confirmation (`backend/src/oob.rs`, receiver routes `/oob/cb/{token}` + `/oob/dtd/{token}`, internal query route `/api/internal/oob/hits`). `check_ssrf`/`check_xxe`/`check_cmd_injection` each gained an additive blind-confirmation probe variant, gated on `RULESCAN_OOB_BASE_URL` being configured and only tried when the existing in-band heuristics found nothing, so it can't regress current detection. In-memory correlation store (no DB migration) — a scan tags a tentative low-noise finding with a token, waits `RULESCAN_OOB_WAIT_SECS` (default 5s), then either upgrades it to a real high-confidence finding with callback evidence or drops it if nothing came back. Local-first: works out of the box against same-docker-network or same-machine test targets (`http://backend:5177`); needs a real public URL in front of `backend` before it's useful against internet-facing targets — no code changes required for that, just the env var. Not yet live-verified against a real vulnerable target (unit tests only so far).
- ~~DOM XSS requires browser crawling.~~ — done 2026-07-09: headless-Chromium DOM XSS detection (`scripts/dom-xss-probe.mjs` + `scanner/browser.rs::probe_dom_xss`, new rule `RS-ACTIVE-XSS-DOM`). Confirmed-execution-only (zero FP), probes URL fragment + query params, runs as a dedicated scan phase. Node+Playwright+Chromium bundled into the worker Docker image so it runs in the real compose stack (which also revived the previously-dormant browser route-discovery there).
- Deep API fuzzing requires OpenAPI/Postman import and strict request budgets.

## UX Roadmap

- Jobs/Targets dashboard.
- Scan detail timeline with live events.
- Finding diff across scans.
- Evidence viewer with redaction badges.
- Report builder and preview.
- Rule pack toggles.
- Auth profile manager.
- Schedule manager.
- Notifications: email/webhook.

## "Billion-Dollar" Quality Bar

Chaos starts looking like a serious commercial product when these are true:

- Safe scope enforcement is boring and reliable.
- Authenticated scan setup is simple and reusable.
- Reports look professional without hand-editing.
- Findings have evidence, lifecycle, and retest state.
- Repeat scans show trends and deltas.
- Operators can debug worker/API failures quickly.
- Secrets are encrypted, redacted, and retained by policy.
- CI catches broken builds before users do.

