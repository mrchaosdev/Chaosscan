# RuleScan

RuleScan is a local-first web security assessment workbench inspired by tools such as Acunetix and OWASP ZAP. The current implementation is a safe product foundation for authorized customer testing: a Rust backend, a Next.js TypeScript frontend, baseline JSON rules, a durable scan job lifecycle, and PostgreSQL persistence.

## Stack

- Backend: Rust, Axum, Reqwest, Scraper, SQLx
- Frontend: Next.js, React, TypeScript
- Database: PostgreSQL
- Queue: durable PostgreSQL job records with a separate Rust worker in `worker/`; Redis is provisioned for the next external broker step
- Container: Docker / Docker Desktop

## What Works Now

- Same-origin HTTP crawler with page limits
- Passive checks for security headers, cookies, forms, mixed content, directory listings, and information disclosure
- Authorized active checks for common exposed files, robots.txt sensitive paths, and security.txt metadata
- JSON rule set at `rules/baseline.json`
- API routes for health, rules, async scan jobs, scan history, and stored reports
- Next.js UI with scan profiles, filters, inspector panel, history, and JSON/HTML export
- PostgreSQL storage for scan runs, scan pages, findings, status transitions, and failure messages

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

Start Postgres and Redis:

```powershell
docker compose up -d postgres redis
```

Run the Rust backend:

```powershell
$env:DATABASE_URL='postgres://rulescan:rulescan@127.0.0.1:15432/rulescan'
$env:REDIS_URL='redis://127.0.0.1:6379'
cargo run --manifest-path backend/Cargo.toml
```

Run the worker in another terminal:

```powershell
$env:DATABASE_URL='postgres://rulescan:rulescan@127.0.0.1:15432/rulescan'
$env:REDIS_URL='redis://127.0.0.1:6379'
cargo run --manifest-path worker/Cargo.toml
```

Run the frontend in another terminal:

```powershell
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
$job = Invoke-RestMethod http://localhost:5177/api/scan-jobs -Method Post -ContentType 'application/json' -Body '{"target":"http://localhost:3000","maxPages":5,"activeChecks":false,"authorized":true}'
Invoke-RestMethod "http://localhost:5177/api/scans/$($job.scanId)"
```

Run active checks only when the target is in your authorized scope:

```powershell
$job = Invoke-RestMethod http://localhost:5177/api/scan-jobs -Method Post -ContentType 'application/json' -Body '{"target":"http://localhost:3000","maxPages":5,"activeChecks":true,"authorized":true}'
Invoke-RestMethod "http://localhost:5177/api/scans/$($job.scanId)"
```

The legacy `/api/scan` route is kept for simple clients. It creates a job and waits briefly for small scans to complete.

## Configuration

- `DATABASE_URL`: enables PostgreSQL persistence and async scan jobs.
- `REDIS_URL`: kept for the next broker step and shown in health output.
- `RULESCAN_RULES_PATH`: path to the JSON rule file.
- `RULESCAN_CORS_ORIGINS`: comma-separated browser origins allowed to call the Rust API directly. Defaults to `http://localhost:3000,http://127.0.0.1:3000`; use `*` only for local experiments.
- `RULESCAN_MAX_PAGES_CAP`, `RULESCAN_TIMEOUT_SECS`, `RULESCAN_MAX_BODY_BYTES`: scan guardrails.
- `RULESCAN_STALE_JOB_SECS`: stale worker requeue window and scan duration guardrail.
- `RULESCAN_ALLOW_PRIVATE_TARGETS`: keep `false` for public deployments; set `true` only for approved internal scopes.

## Checks

```powershell
cargo check --manifest-path backend/Cargo.toml
cargo check --manifest-path worker/Cargo.toml
npm --prefix frontend run lint
npm --prefix frontend run build
```

## Next Milestones

- Move the current database-backed worker queue to Redis/RabbitMQ when horizontal scale is needed
- Add Playwright browser crawling for JavaScript-heavy sites
- Add authentication, customer workspaces, scan schedules, and role-based access
- Add request/response evidence capture with redaction
