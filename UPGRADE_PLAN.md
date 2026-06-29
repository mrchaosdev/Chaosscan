# RuleScan Upgrade Plan

> **Cap nhat lan cuoi: 2026-06-28**

Tai lieu nay la blueprint nang cap RuleScan tu mot local-first scanner dang chay duoc thanh mot san pham web security assessment nghiem tuc cho khach hang da uy quyen. Muc tieu khong phai copy Acunetix 1:1, ma xay mot nen tang co kien truc tot, an toan, mo rong duoc, co reporting va workflow du de dung trong thuc te.

## Muc Tieu San Pham

RuleScan nen tien toi cac nhom nang luc sau:

- Scan web application theo target/scope duoc khai bao ro rang.
- Ket hop crawler HTTP va browser crawling bang Playwright cho site JavaScript-heavy.
- Co rule engine de quan ly passive checks, active checks, metadata, remediation, references va confidence.
- Co queue/worker rieng cho scan jobs, retry, timeout, cancellation va progress.
- Co PostgreSQL lam source of truth cho customer, target, scan, finding, evidence, report.
- Co UI Next.js de tao target, chon profile scan, xem progress, triage findings, export report.
- Co guardrails de dam bao chi scan target duoc uy quyen.
- Co observability, audit log, backup, deployment va test suite du de van hanh.

## Hien Trang Codebase (2026-06-28)

Stack hien tai:

- Backend: Rust, Axum, Reqwest, Scraper, SQLx.
- Frontend: Next.js, React, TypeScript.
- Worker: Rust worker rieng trong `worker/`.
- Database: PostgreSQL.
- Queue hien tai: bang `scan_runs` trong PostgreSQL, worker claim job bang SQL.
- Redis: da provision trong Docker, chua dung lam broker chinh.
- Rule file: `rules/baseline.json`.
- Docker: `compose.yaml` chay `postgres`, `redis`, `backend`, `worker`, `frontend`.

Da co (xac nhan qua code):

- API health, rules, scan jobs, scan history, stored report.
- Passive scanner voi same-origin crawl, header/cookie/form/mixed-content/info disclosure checks.
- Active checks co gate `authorized=true`.
- DB luu scan runs, pages, findings va status transitions.
- UI scan, history, filters, inspector va export.
- Docker healthcheck cho backend/frontend.
- `.gitignore` da cover `backend/target`, `worker/target`, `node_modules`, `.next`, report JSON.
- Migration `001_init.sql` da co: `organizations`, `projects`, `targets`, `scan_runs`, `findings`.
- `backend/src/api/` da co: `handlers.rs`, `mod.rs`, `responses.rs`, `state.rs`.
- Frontend API routes: `/api/health`, `/api/rules`, `/api/scan`, `/api/scan-jobs`, `/api/scans`.

Con thieu (gap so voi ke hoach):

- Khong co `.env.example`.
- Khong co CI pipeline (chua co `.github/`).
- `scanner.rs` van la mot file phang, chua tach sang `scanner/` subfolder co `scope.rs`.
- Khong co `app/`, `domain/`, `db/`, `queue/`, `telemetry/` folders.
- Schema thieu: `scan_events`, `evidence_items`, `reports`, `audit_events`, `finding_instances`.
- `findings` chua co `fingerprint`, `status`, `first_seen_at`, `last_seen_at`.
- Khong co SSRF protection, scope policy, per-host rate limit.
- Targets API (CRUD) chua co trong handlers.
- Khong co cancel scan endpoint.
- Khong co scan profile model.

## Nguyen Tac Kien Truc

1. Scan phai theo scope.
   Moi request ra ngoai target phai qua scope policy. Khong follow arbitrary redirect ra domain khac neu profile khong cho phep.

2. Active checks phai co authorization.
   Moi active check can `authorized=true`, scan profile ro rang, audit log va rate limit.

3. Engine va product workflow phai tach nhau.
   Scanner khong nen biet ve UI. API/worker dieu phoi job, scanner chi nhan target + options + rules + scope policy.

4. Evidence phai co redaction.
   Request/response evidence huu ich cho khach hang, nhung phai redact secrets, tokens, cookies, authorization headers.

5. Finding phai co identity on dinh.
   Cung mot issue o cung mot asset/parameter can co fingerprint de dedupe va tracking qua cac lan scan.

6. Moi nang cap lon phai co migration va test.
   Khong sua schema truc tiep trong code runtime ma khong co migration file ro rang.

7. Docker la duong chay chuan.
   Local dev co the chay rieng tung process, nhung release/smoke test nen qua Docker Compose.

## Kien Truc Muc Tieu

```text
frontend/ Next.js
  -> API proxy / UI
  -> backend Axum API
      -> PostgreSQL
      -> Redis/RabbitMQ queue
      -> object storage or local evidence store
  -> worker Rust scan workers
      -> HTTP crawler
      -> Playwright browser crawler service
      -> rules engine
      -> evidence capture/redaction
```

Backend nen chia theo domain:

```text
backend/src/
  api/
    mod.rs          [DA CO]
    handlers.rs     [DA CO - can mo rong]
    responses.rs    [DA CO]
    state.rs        [DA CO]
    extractors.rs   [THIEU]
  app/
    scan_service.rs [THIEU]
    target_service.rs [THIEU]
    report_service.rs [THIEU]
    auth_service.rs   [THIEU]
  domain/
    scan.rs         [THIEU]
    target.rs       [THIEU]
    finding.rs      [THIEU]
    rule.rs         [THIEU]
    user.rs         [THIEU]
  db/
    mod.rs          [THIEU]
    migrations.rs   [THIEU]
    scans.rs        [THIEU]
    findings.rs     [THIEU]
    targets.rs      [THIEU]
  scanner/
    mod.rs          [THIEU - hien la scanner.rs phang]
    crawler.rs      [THIEU]
    scope.rs        [THIEU - URGENT]
    http_client.rs  [THIEU]
    checks/         [THIEU]
    evidence.rs     [THIEU]
  queue/
    mod.rs          [THIEU]
    postgres_queue.rs [THIEU]
    redis_queue.rs  [THIEU]
  telemetry/
    mod.rs          [THIEU]
```

Khong can tach het ngay. Tach theo tung phase de codebase khong bi vo.

## Roadmap Theo Phase

### Phase 0: Hygiene Va Nen Tang Dev — [PARTIAL]

Muc tieu: lam repo sach, build lap lai duoc, onboarding de.

**Da xong:**
- [x] `.gitignore` cover `backend/target`, `worker/target`, `node_modules`, `.next`, reports.
- [x] Migration files trong `backend/migrations/`.
- [x] Docker Compose chay duoc stack day du.

**Con lai:**
- [ ] Khoi tao git repo (`git init`, commit dau tien).
- [ ] Them `.env.example` cho root/backend/worker/frontend voi tat ca bien can thiet.
- [ ] Them script root trong `package.json`:
  - `check`: cargo check backend + worker, frontend lint.
  - `build`: frontend build, backend/worker release build.
  - `test`: Rust tests + frontend tests.
  - `docker:smoke`: up stack, call health, enqueue scan, assert completed.
- [ ] Them CI pipeline (`.github/workflows/`):
  - Rust fmt/check/test.
  - npm lint/build.
  - Docker build.
  - Smoke test voi Postgres service.

Definition of done:

- Clone repo moi, chay `docker compose up --build -d`, app len healthy.
- Chay mot command check duy nhat pass.
- Khong co generated artifacts trong file list chinh.

---

### Phase 1: Scan Core Vung Chac — [PARTIAL]

Muc tieu: scanner co scope policy, crawl state machine va dedupe tot.

**Da xong:**
- [x] HTTP crawler co same-origin crawl co ban.
- [x] HashSet visited URLs (co dedupe co ban).
- [x] max_pages limit.

**Con lai:**
- [ ] Tach `scanner.rs` thanh `backend/src/scanner/mod.rs`.
- [ ] Tao `scanner/scope.rs`:
  - normalize target origin.
  - allowlist host/path.
  - reject private IP/metadata endpoints neu target khong phai local lab.
  - handle redirect policy — **URGENT: hien tai khong co SSRF guard**.
- [ ] Mo rong crawler state:
  - normalized URL fingerprint (remove fragments, sort query params).
  - max depth (hien chua co depth tracking).
  - per-host rate limit.
  - timeout per request va global deadline.
- [ ] Luu crawl graph:
  - page -> links.
  - page -> forms.
  - page -> discovered assets.
- [ ] Them progress fields:
  - `queued_count`, `visited_count`, `finding_count`, `current_url`.
  - API tra progress cho UI.
- [ ] Migration: them `scan_events` table cho progress tracking.

Definition of done:

- Scanner khong vuot scope khi gap redirect/link ngoai domain.
- Job co progress trong DB.
- Same target scan lai khong bi duplicate URLs qua nhieu bien the thua.

---

### Phase 2: Playwright Browser Crawling — [PENDING]

Muc tieu: quet duoc SPA/JS-heavy app.

Thiet ke:

- Worker Rust dieu phoi job.
- Playwright co the la:
  - Node sidecar service trong Docker.
  - Hoac Rust worker spawn Playwright CLI/browser process.
- Browser crawler tra ve:
  - visited routes.
  - network requests.
  - forms/input fields.
  - DOM snapshots da sanitize.
  - screenshots tuy profile.
  - console errors.

Viec nen lam:

- [ ] Them service Docker `browser-worker` hoac `playwright`.
- [ ] Them scan option:
  - `crawlMode`: `http`, `browser`, `hybrid`.
  - `maxDepth`.
  - `browserTimeoutSecs`.
  - `captureScreenshots`.
- [ ] Them API/DB fields cho crawl mode.
- [ ] UI cho chon crawl mode bang segmented control.
- [ ] Evidence tu browser phai redact cookies/localStorage/sessionStorage neu luu.

**Nhan xet:** Phase nay nen lam sau khi Phase 1 scope.rs xong, vi browser crawler cung phai respect scope policy.

Definition of done:

- Quet duoc Next/React app co route render bang JS.
- UI hien thi route/browser evidence.
- Browser timeout khong lam crash worker.

---

### Phase 3: Rule Engine Chuan — [PARTIAL]

Muc tieu: rules khong chi la JSON baseline don gian, ma co schema, tags, version va tests.

Rule schema nen co:

- `id`
- `title`
- `description`
- `severity`
- `confidence`
- `category`
- `cwe`
- `owasp`
- `tags`
- `checkType`: `passive`, `active`, `browser`
- `enabled`
- `risk`
- `remediation`
- `references`
- `matchers`
- `evidenceTemplate`

**Da xong:**
- [x] `rules/baseline.json` co basic rule structure.
- [x] Rule co severity, confidence, remediation, references.
- [x] Active checks co gate `authorized=true`.

**Con lai:**
- [ ] Them JSON schema validation cho rules (validate khi boot).
- [ ] Them rule tests voi fixture HTML/response.
- [ ] Tach checks thanh modules:
  - `checks/headers.rs`
  - `checks/cookies.rs`
  - `checks/forms.rs`
  - `checks/content_disclosure.rs`
  - `checks/tls.rs`
  - `checks/browser_dom.rs`
- [ ] Them rule packs:
  - baseline (da co).
  - compliance headers.
  - authenticated app.
  - active safe probes.

Definition of done:

- Rule sai schema lam startup fail ro error.
- Moi rule quan trong co fixture test.
- UI co filter theo category/tags/severity/confidence.

---

### Phase 4: Active Checks An Toan — [PARTIAL]

Muc tieu: tang detection nhung khong bien tool thanh thu cong pha hoai.

Guardrails bat buoc:

- `authorized=true` — **da co gate**.
- target scope da khai bao — **chua co scope model**.
- rate limit — **chua co**.
- request budget — **chua co**.
- audit log — **chua co**.
- timeout ngan — **co ban da co`.
- khong destructive payload.
- khong brute force credentials.
- khong fuzz tran lan neu khong co profile rieng.

**Con lai:**
- [ ] Them `scan_profiles` model:
  - passive.
  - standard.
  - authenticated.
  - active-safe.
- [ ] Them `check_budget`:
  - max requests.
  - max requests per second.
  - max active probes per form/parameter.
- [ ] Them `scope_approval`:
  - who approved.
  - approved_at.
  - expires_at.
- [ ] Audit log moi active request.
- [ ] UI hien warning ro khi bat active checks.

Definition of done:

- Active scan khong chay neu thieu approval.
- Moi active request co audit trace.
- UI hien warning ro khi bat active checks.

---

### Phase 5: Persistence, Evidence Va Reporting — [PARTIAL]

Muc tieu: report du cho khach hang, findings co lifecycle.

**Da co trong schema:**
- [x] `organizations`
- [x] `projects`
- [x] `targets`
- [x] `scan_runs`
- [x] `findings` (co ban)

**Thieu trong schema:**
- [ ] `target_scopes`
- [ ] `scan_profiles`
- [ ] `scan_jobs` (tach khoi scan_runs)
- [ ] `scan_pages` (pages hien luu inline, can tach ra)
- [ ] `scan_requests` / `scan_responses`
- [ ] `finding_instances` (voi fingerprint va lifecycle)
- [ ] `evidence_items`
- [ ] `reports`
- [ ] `audit_events`

**Can them vao `findings`:**
- [ ] `fingerprint` (hash cua target + url + parameter + location).
- [ ] `status`: open, confirmed, false_positive, accepted_risk, fixed.
- [ ] `first_seen_at`, `last_seen_at`, `fixed_at`.
- [ ] `owner`, `notes`.

**Evidence model can xay dung:**
- request method/url/headers/body snippet.
- response status/headers/body snippet.
- screenshot path.
- DOM snippet.
- redaction status.
- storage backend.

**Report can co:**
- Executive summary.
- Severity breakdown.
- Scope and methodology.
- Findings with impact/remediation/evidence.
- Appendix: scan profile, ruleset version, timestamps.
- Export HTML/PDF/JSON.

**Mig plan:**
1. `002_add_finding_fingerprint.sql` — them `fingerprint`, `status`, lifecycle fields vao `findings`.
2. `003_add_scan_events.sql` — progress tracking.
3. `004_add_evidence_items.sql`.
4. `005_add_reports.sql`.
5. `006_add_audit_events.sql`.

Definition of done:

- Scan moi cap nhat lifecycle cua finding cu.
- Report co scope/methodology de gui khach hang.
- Evidence khong lam leak secret raw.

---

### Phase 6: Product Workflow — [PENDING]

Muc tieu: dung nhu mot ung dung cho team/khach hang.

Can co:

- [ ] Auth:
  - local admin first.
  - API token.
  - optional OIDC later.
- [ ] Multi-tenant:
  - organization (schema da co).
  - project (schema da co).
  - target (schema da co).
  - role-based access.
- [ ] Target management UI:
  - create target.
  - verify ownership/scope.
  - credentials profile.
  - scan schedule.
  - **API CRUD targets chua co trong handlers**.
- [ ] Scan scheduling:
  - one-off.
  - recurring.
  - pause/resume/cancel — **cancel endpoint chua co**.
- [ ] Notifications:
  - email/webhook.
  - high severity found.
  - scan failed.
  - report ready.

Definition of done:

- User khong can POST API thu cong de tao scan.
- Moi target co owner/scope/profile.
- Lich scan va report co trong UI.

---

### Phase 7: Queue Va Scale — [PARTIAL]

Hien tai Postgres queue la du cho local/small deployments. Khi can scale:

- Redis/BullMQ neu co Node worker/Playwright orchestration.
- RabbitMQ neu can routing/retry/dead-letter ro rang.
- Postgres van la source of truth.

**Da co:**
- [x] Postgres queue co ban (worker claim bang SQL).
- [x] Redis da provision nhung chua dung lam broker.

**Con lai:**
- [ ] Them status day du: `queued`, `running`, `cancel_requested`, `cancelled`, `completed`, `failed`, `timed_out`.
- [ ] Idempotent claim (check concurrent worker conflict).
- [ ] Retry voi exponential backoff.
- [ ] Dead-letter state.
- [ ] Cancellation token.
- [ ] Heartbeat (worker co bao hieu con song).
- [ ] Cancel scan tu UI co hieu luc.

Thiet ke queue:

- Job payload nho: chi chua `scan_run_id`.
- Worker load config tu DB.
- Idempotent claim.
- Retry voi exponential backoff.
- Dead-letter state.
- Cancellation token.
- Heartbeat.

Definition of done:

- Tat worker giua chung, job stale duoc requeue hoac fail dung policy.
- Start nhieu worker khong claim cung mot job.
- Cancel scan tu UI co hieu luc.

---

### Phase 8: Observability Va Operations — [PARTIAL]

Muc tieu: loi scan/worker/API co the debug trong production.

**Da co:**
- [x] Health endpoint `/health` va `/api/health`.
- [x] Docker healthcheck.

**Con lai:**
- [ ] Structured logs JSON cho backend/worker.
- [ ] Request id / trace id.
- [ ] Metrics endpoint:
  - scan jobs by status.
  - worker active jobs.
  - request duration.
  - findings by severity.
  - queue latency.
- [ ] OpenTelemetry optional.
- [ ] `/metrics` endpoint (protected or internal only).
- [ ] Backup cron cho PostgreSQL volume.
- [ ] Retention policy:
  - body evidence retention days.
  - report retention.
  - audit event retention.

Definition of done:

- Docker/CI smoke test doc ro.
- Logs du de debug job failed.
- Health fail neu DB khong truy cap duoc.

---

### Phase 9: Frontend Nang Cap — [PARTIAL]

Muc tieu: UI giong mot workbench, khong phai demo page.

**Da co:**
- [x] Scan launcher co basic form.
- [x] Scan history list.
- [x] Finding inspector (side panel).
- [x] Export report.
- [x] Filters co ban theo severity/status.

**Con lai:**
- [ ] Dashboard:
  - scan status summary.
  - risk trend chart.
  - top open findings.
  - recent scans.
- [ ] Targets screen:
  - list/create/edit target.
  - scope rules config.
  - verification status.
- [ ] Scan launcher nang cap:
  - target picker (thay vi text field).
  - profile selector.
  - crawl mode selector.
  - authentication profile.
  - safety confirmation dialog.
- [ ] Scan detail nang cap:
  - progress timeline real-time.
  - pages crawled list.
  - logs/events tab.
- [ ] Finding detail nang cap:
  - full evidence viewer.
  - remediation.
  - history / status transitions.
  - inline status change (open -> confirmed -> false_positive...).
- [ ] Reports screen:
  - generate report.
  - preview.
  - export HTML/PDF/JSON.

UI patterns:

- Tables for repeatable operational data.
- Filters for severity/status/category.
- Tabs for report/findings/pages/events.
- Side panel for finding inspector.
- Badges for status/severity.
- Avoid marketing hero layout.

Definition of done:

- Mot analyst co the tao target, chay scan, triage findings, export report trong UI.
- Long text/evidence khong lam vo layout mobile/desktop.

---

## API Muc Tieu

**Da co:**

```text
GET    /health
GET    /api/health
GET    /api/rules
POST   /api/scan-jobs
GET    /api/scans
GET    /api/scans/:scanId
POST   /api/scan  (compat endpoint)
```

**Con thieu:**

```text
GET    /api/rules/:ruleId

GET    /api/targets             [THIEU]
POST   /api/targets             [THIEU]
GET    /api/targets/:targetId   [THIEU]
PATCH  /api/targets/:targetId   [THIEU]

GET    /api/scan-profiles       [THIEU]
POST   /api/scan-profiles       [THIEU]

GET    /api/scan-jobs/:scanId   [THIEU]
POST   /api/scan-jobs/:scanId/cancel  [THIEU]

GET    /api/scans/:scanId/pages    [THIEU]
GET    /api/scans/:scanId/findings [THIEU - hien inline trong scan]
GET    /api/scans/:scanId/events   [THIEU]

PATCH  /api/findings/:findingInstanceId  [THIEU]
POST   /api/reports             [THIEU]
GET    /api/reports/:reportId   [THIEU]
```

Response convention hien tai: tra thang object. Nen nhat quan:

```json
{
  "data": {},
  "meta": {},
  "error": null
}
```

Hoac giu response hien tai cho don gian, nhung phai nhat quan mot kieu.

## Database Upgrade Notes

Migration sequence nen lam lan luot:

1. [x] `001_init.sql` — organizations, projects, targets, scan_runs, findings, indexes co ban.
2. [ ] `002_add_finding_fingerprint.sql` — them `fingerprint`, `status`, `first_seen_at`, `last_seen_at`, `fixed_at`, `owner`, `notes` vao `findings`.
3. [ ] `003_add_scan_events.sql` — progress tracking, `queued_count`, `visited_count`, `current_url`.
4. [ ] `004_add_evidence_items.sql` — luu request/response evidence voi redaction.
5. [ ] `005_add_reports.sql` — luu report metadata.
6. [ ] `006_add_audit_events.sql` — ai lam gi, khi nao.
7. [ ] `007_add_scan_profiles.sql` — profile va scope approval.
8. [ ] `008_add_users_auth.sql` — users/auth khi san pham can login.

Moi migration can:

- forward SQL.
- backward strategy hoac note khong rollback.
- data backfill neu can.
- index cho query UI hay dung.

Index quan trong (them dan):

- [x] `idx_targets_project_id`.
- [x] `idx_scan_runs_target_id`.
- [x] `idx_findings_scan_run_id`.
- [x] `idx_findings_severity`.
- [ ] `scan_runs(status, created_at)`.
- [ ] `scan_runs(target_id, created_at DESC)`.
- [ ] `finding_instances(target_id, fingerprint)`.
- [ ] `scan_events(scan_id, created_at)`.

## Testing Strategy

Rust backend/worker:

- Unit tests:
  - [ ] URL normalization.
  - [ ] scope policy (SSRF block, private IP block).
  - [ ] rule matching.
  - [ ] finding fingerprint.
  - [ ] redaction.
- Integration tests:
  - [ ] API create scan job.
  - [ ] worker claim/complete.
  - [ ] failed scan records error.
  - [ ] stale running job requeue.
- Fixture tests:
  - [ ] sample HTML.
  - [ ] sample headers.
  - [ ] sample cookies.
  - [ ] expected findings.

Frontend:

- [ ] Type check.
- [ ] ESLint.
- [ ] Component tests for finding table/filter.
- [ ] Playwright E2E:
  - launch app.
  - create scan.
  - poll complete.
  - open finding detail.
  - export report.

Docker smoke:

```powershell
docker compose up --build -d
Invoke-RestMethod http://localhost:5177/health
$body = @{ target = 'http://frontend:3000'; maxPages = 2; activeChecks = $false; authorized = $true } | ConvertTo-Json
$job = Invoke-RestMethod http://localhost:3000/api/scan-jobs -Method Post -ContentType 'application/json' -Body $body
Invoke-RestMethod "http://localhost:3000/api/scans/$($job.scanId)"
```

## Security Guardrails

**Can lam som (hien chua co):**

- [ ] SSRF protection — **URGENT, hien tai khong co**:
  - block metadata IP ranges by default (169.254.169.254, etc.).
  - block private networks (10.x, 172.16-31.x, 192.168.x) unless explicitly allowed for local/lab.
  - resolve DNS va validate final IP truoc khi connect.
- [ ] Rate limits:
  - per scan.
  - per host.
  - per user/API token.
- [x] Scope enforcement co ban (same-origin crawl).
- [ ] Scope enforcement nang cao:
  - hostname allowlist.
  - path allowlist/denylist.
  - redirect handling chi follow same-host.
- [x] Active check gate (`authorized=true`).
- [ ] Auth material handling:
  - encrypted credentials.
  - never log raw secrets.
  - redact authorization/cookie headers khoi evidence.
- [ ] Audit log:
  - who started active scan.
  - target.
  - profile.
  - timestamps.
  - cancel/fail/complete events.

Khong nen them:

- destructive payloads.
- brute force password testing.
- uncontrolled fuzzing.
- exploit chaining tu dong ngoai scope.

## Deployment Chuan

Local:

- [x] Docker Compose.
- [ ] `.env.example` (thieu).
- [x] local Postgres volume.

Staging:

- Docker Compose or single VM.
- external Postgres.
- backup cron.
- HTTPS reverse proxy.

Production:

- separate backend, worker, frontend.
- managed Postgres.
- Redis/RabbitMQ.
- object storage for evidence/report.
- secret manager.
- TLS.
- monitoring.
- backup and restore drill.

Container improvements can lam:

- [ ] Non-root user in runtime images.
- [ ] Smaller runtime images.
- [x] Healthcheck da co.
- [ ] Resource limits.
- [ ] Log rotation.

## Definition Of "80% Acunetix-like" Cho RuleScan

Khong can dat 80% theo so luong payload. Nen dat 80% theo workflow:

| Capability | Status |
|---|---|
| Target management and scope approval | PARTIAL (schema co, UI/API chua co) |
| Authenticated and unauthenticated scans | PARTIAL (gate co, profile chua co) |
| HTTP + browser crawling | PARTIAL (HTTP co, browser chua co) |
| Rule packs and configurable scan profiles | PARTIAL (baseline co, profiles chua co) |
| Async scan queue with progress | PARTIAL (queue co, progress chua real-time) |
| Evidence-backed findings | PARTIAL (text evidence co, redaction chua co) |
| Finding lifecycle and dedupe | PENDING |
| Professional reports | PARTIAL (basic export co, professional report chua co) |
| Scheduling | PENDING |
| Multi-user roles | PENDING |
| Stable Docker deployment | YES |
| Observability and audit | PARTIAL (health co, metrics/audit chua co) |

## De Xuat Thu Tu Lam Tiep

Nen lam theo thu tu nay de it rui ro va co gia tri som nhat:

1. **[URGENT]** Them SSRF protection trong `scanner.rs` — block private IP truoc khi tach module.
2. **[HIGH]** Them `.env.example` va git init repo.
3. **[HIGH]** Tach `scanner.rs` thanh `backend/src/scanner/` subfolder + `scope.rs`.
4. **[HIGH]** Migration `002_add_finding_fingerprint.sql` — fingerprint + lifecycle.
5. **[HIGH]** Migration `003_add_scan_events.sql` — progress tracking.
6. **[MEDIUM]** Them Targets API CRUD trong `handlers.rs`.
7. **[MEDIUM]** Them cancel scan endpoint.
8. **[MEDIUM]** UI Targets screen + Scan detail progress real-time.
9. **[MEDIUM]** Them evidence capture/redaction.
10. **[MEDIUM]** Them report generator version 2 co scope/methodology.
11. **[LOW]** Playwright browser crawler.
12. **[LOW]** Chuyen queue sang Redis neu Postgres queue bat dau cham.
13. **[LOW]** Them CI pipeline.

## Checklist Cho Moi Pull Request Lon

- [ ] Co migration neu thay doi DB.
- [ ] Co test cho logic moi.
- [ ] Docker build pass.
- [ ] Health endpoint van OK.
- [ ] Scan smoke test pass.
- [ ] Khong log secret.
- [ ] Khong vuot target scope.
- [ ] UPGRADE_PLAN cap nhat neu thay doi workflow.
