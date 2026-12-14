# Chaos — Operator Guide

For the team members who **run scans and deliver reports to clients**. No coding
required — everything is done through the web UI. For deeper technical detail see
`README.md`; for standards/engine internals see `frontend/ASSESSMENT_STANDARDS.md`
and `frontend/EXTERNAL_TOOL_EVIDENCE.md`.

## Contents

1. [Golden rules](#1-golden-rules-read-first)
2. [Prerequisites](#2-prerequisites)
3. [Starting & stopping the stack](#3-starting--stopping-the-stack)
4. [Logging in](#4-logging-in)
5. [Getting around the app](#5-getting-around-the-app)
6. [Running a scan](#6-running-a-scan)
7. [Testing Standards reference](#7-testing-standards-reference)
8. [Engines reference](#8-engines-reference)
9. [Authenticated scanning](#9-authenticated-scanning)
10. [What Chaos actually detects](#10-what-chaos-actually-detects)
11. [Monitoring a running scan](#11-monitoring-a-running-scan)
12. [Reviewing findings — the critical human step](#12-reviewing-findings--the-critical-human-step)
13. [Exporting reports](#13-exporting-reports)
14. [Jobs, recurring scans & comparison](#14-jobs-recurring-scans--comparison)
15. [Scan history](#15-scan-history)
16. [What the app handles automatically](#16-what-the-app-handles-automatically)
17. [Troubleshooting](#17-troubleshooting)
18. [Updating the app (lead only)](#18-updating-the-app-lead-only)
19. [Backup & restore (lead only)](#19-backup--restore-lead-only)
20. [Pre-delivery checklist](#20-pre-delivery-checklist)

---

## 1. Golden rules (read first)

These are non-negotiable and matter more than any feature below.

- **Never scan a target without written client authorization** that names the
  exact domains/URLs in scope, the time window, and who approved it. An active
  scan is intrusive testing; running it without permission is illegal regardless
  of what the UI lets you click.
- **Always review results before delivering.** Chaos is an automated tool — it
  can and does report false positives. The human review step is what the client
  is paying for and what protects your reputation. Never send a raw scan dump.
- **Only scan what is in scope.** Even with authorization, do not scan domains or
  subdomains outside the approved list.
- **Keep secrets internal.** The `.env` file (admin password, encryption key,
  session secret) is held by the lead. Never paste it into chat, never commit it.
- **Do not enable `RULESCAN_ALLOW_PRIVATE_TARGETS` on the production stack.**
  It disables the safety check that blocks internal/loopback targets.

---

## 2. Prerequisites

- **Docker Desktop** installed and running.
- The **`.env`** file (obtained from the lead) placed in the project root folder.
- Admin **login credentials** (username + password — they live in `.env`).
- The target must be **reachable from this machine over the public internet**
  (Chaos scans from wherever the stack runs; it cannot reach a target that sits
  behind the client's firewall unless you have VPN/network access to it).

---

## 3. Starting & stopping the stack

Open a terminal in the project root.

**Start:**

```bash
docker compose up -d
```

Wait ~30–60 seconds for services to boot. Then confirm everything is healthy:

```bash
docker compose ps
```

All services should show `Up` / `healthy`. Quick health checks:

```bash
curl http://localhost:3000/api/health      # frontend
curl http://localhost:5177/health          # backend
```

**Stop (keeps all data):**

```bash
docker compose down
```

> ⚠️ **Never run `docker compose down -v`.** The `-v` flag deletes the database
> volume — every job, scan, and finding is wiped permanently. Plain `down` stops
> the stack while keeping all data.

---

## 4. Logging in

- Open **http://localhost:3000** in a browser.
- Log in with the admin username/password from `.env`.
- The whole team shares this single account — this is an internal tool by design;
  there is no per-user login.

---

## 5. Getting around the app

The left sidebar has:

| Section | What it's for |
|---|---|
| **Findings** (home) | Run a new scan; view/triage the current scan's findings. |
| **Jobs** (`/customers`) | One entry per website/client; groups repeat scans, dedupes findings, shows scan-over-scan comparison, and does client-level report export. |
| **History** | Chronological list of every scan run; click any row to reload its full report. |
| **Rules** | The full catalogue of checks Chaos performs, with descriptions, impact, and remediation. Useful for explaining coverage to a client. |
| **Guide** | In-app quick reference. |

There is also a scan-status pill under the page title showing the current
state (Ready / Scanning / Complete / Error) and the storage backend.

---

## 6. Running a scan

On the **Findings** (home) page:

1. **Enter the target URL** (e.g. `https://client.com/`).

2. **Pick a Testing Standard** — this sets sensible defaults and enforces a
   process gate. See the [Testing Standards reference](#7-testing-standards-reference).

3. **Pick an Engine** — the scanning tool. Default to **Chaos**. See the
   [Engines reference](#8-engines-reference).

4. **Set the URL cap** — the maximum number of pages/URLs to crawl. Higher = more
   thorough but slower. Each standard has a minimum; the default matches it.

5. **Tick "Authorized"**, then click the **Briefcase** button (Job & Compliance)
   and fill in:
   - **Customer** — client name.
   - **Engagement** — name of this assessment round.
   - **Authorized By** — the ticket / email / contract that approved it.
   - **Scope Hosts** — the domain(s) in scope (e.g. `client.com`).
   - **Scope Notes** — optional (contract ref, time window, exclusions).
   - If the selected standard **requires** these fields, the Briefcase button
     **glows** until they're filled, and **Run** stays blocked until they are.

6. **(Optional) Authenticated scan** — click the **KeyRound** button if the target
   needs a login. See [Authenticated scanning](#9-authenticated-scanning).

7. Click **Run**.

> The app blocks submission and shows the first blocking issue in the command bar
> if the selected standard's requirements aren't met (e.g. missing Authorized By).

---

## 7. Testing Standards reference

Every standard defaults to the **Chaos** engine but you may switch engines freely.
"Active" means intrusive checks are run (and authorization is required).

| Standard | Default URL cap | Type | Requires | Use when |
|---|---|---|---|---|
| **Baseline Hygiene** | 20 | Passive | — | Quick first look / recurring hygiene; safe, non-intrusive. |
| **Client Acceptance** | 50 | Active | Authorized, Authorized By, Scope Hosts | The standard client-ready assessment. |
| **OWASP DAST** | 75 | Active | Authorized, Authorized By, Scope Hosts | Broader OWASP-style dynamic testing. |
| **Deep DAST** | 150 | Active | Authorized, Authorized By, Scope Hosts | Deepest crawl + route mining + API discovery. |
| **Authenticated Workflow** | 35 | Active | + login/headers (auth material) | Apps where the value is behind a login. |
| **ISO 27001 Evidence Pack** | 75 | Active | Authorized, Authorized By, Scope Hosts | Produces evidence mapped to ISO/IEC 27001:2022 controls. |
| **Release Gate** | 100 | Active | Authorized, Authorized By, Scope Hosts | Strict pre-release gate — **fails** if any critical/high remains. |

The **Assessment Standard** gate panel on the page shows Pass / Review / Fail and
which checks are met — useful as a go/no-go summary for the client.

---

## 8. Engines reference

Chaos can launch each of these itself — no need to install or run them separately.

| Engine | What it does | Notes |
|---|---|---|
| **Chaos** | The native engine — deepest coverage: passive checks, active injection/auth/JWT/SSRF/XXE probes, DOM XSS, JS-bundle secrets, runtime signals. | **Default.** The only engine that applies authentication (headers/login). |
| **ZAP** | OWASP ZAP spider + active scan. | Runs unauthenticated; complements Chaos with a second engine's perspective. |
| **Nmap** | Network port scan (unprivileged TCP connect). | Reports open services/ports. |
| **Nikto** | Web server misconfiguration/known-file scan. | Reports server hardening issues. |

You can run several engines against the **same job** on different runs; the Jobs
view merges their findings into one deduplicated picture.

---

## 9. Authenticated scanning

Only the **Chaos** engine applies authentication. Click **KeyRound** and use one of:

- **Custom headers** — paste headers the app should send on every request, e.g.
  a session `Cookie`, an `Authorization: Bearer …` token, or an API key header.
- **Login Flow** — let Chaos log in itself. Fields:
  - **Login URL** (same-origin, e.g. `/login`)
  - **Method** (POST/GET), **User Field** / **Password Field** (the form field
    names), **Username** / **Password** (test account credentials)
  - **Success URL** and success/failure text markers (to confirm login worked)
  - Optional **Second Account** — enables cross-account access testing (checks
    whether account B can reach account A's data — a real privilege-escalation bug).

Credentials you enter are **encrypted at rest** and are never returned in reports
or the API. Use a **dedicated test account** provided by the client, never a real
admin/production account.

---

## 10. What Chaos actually detects

Useful for scoping conversations and explaining value to a client. Chaos combines:

- **~85 rule checks** (40 passive, 45 active): security headers, cookies, CORS,
  cache-control, mixed content, info/secret disclosure, injection (SQL/NoSQL/LDAP/
  command/template/EL/SSI/CRLF), XSS (reflected/stored), path traversal/LFI, SSRF,
  XXE, IDOR, mass assignment, JWT weaknesses, GraphQL, default credentials, file
  upload, prototype pollution, request smuggling, auth/verb bypass, and more.
- **DOM-based XSS** — renders pages in a real headless browser and reports only
  payloads that actually execute (zero false positives), including fragment-based
  XSS the server never sees.
- **Out-of-band confirmation** — for blind SSRF/XXE/command injection, confirms via
  a real callback rather than a guess (needs a public callback URL for
  internet-facing targets; works on the docker network by default).
- **JavaScript bundle secrets** — scans the actual bundled client-side JS
  (`/_next/static/…`, etc.) for hardcoded API keys, private keys, and connection
  strings — where AI-assisted / "vibe-coded" apps most often leak them.
- **Runtime browser signals** — captures what a real session sees: `console`
  output, actual `localStorage`/`sessionStorage` values, and same-origin XHR/fetch
  JSON response bodies (e.g. an API returning more fields than the UI shows).
- **Nmap** (open ports/services) and **Nikto** (web server hardening) as extra
  engines.

**Out of scope (be honest with clients):** this is automated dynamic assessment,
**not a full manual penetration test**. It does not cover business-logic flaws that
require human reasoning (e.g. a "trial expired" feature re-enabled by editing the
page in DevTools), and it does not replace secure code review.

---

## 11. Monitoring a running scan

- The status bar under the title shows **% complete, current rule, URLs scanned,
  and ETA**.
- While a scan is active, the findings table shows a stable "Scanning" state; the
  full table appears **once, when the scan finishes** (so the page doesn't jump).
- You can **Stop** a scan at any time.
- Duration ranges from a few minutes to tens of minutes depending on engine, URL
  cap, and whether browser phases (DOM XSS / runtime signals) run.

---

## 12. Reviewing findings — the critical human step

**Never deliver a raw scan.** After a scan finishes:

1. **Read the top counts** — Critical / High / Medium / Low.
2. **Open every Critical and High** to bring up the **Inspector**:
   - **Impact** — plain-language "what happens if exploited" (shown for every rule).
   - **Evidence tab** — the real request/response. Use it to confirm the finding is
     genuine, not noise.
   - **Confidence** — high/medium/low, how sure the tool is.
   - **CVSS / CWE / OWASP** badges — severity and classification.
3. **Handle false positives** — if a finding is clearly not real (e.g. a signature
   matched generic page text), mark its workflow status / add a note and **exclude
   it from what you send the client**.
4. **Keep genuine findings**, optionally add remediation notes.
5. Only after triage → export.

**Why this matters:** Chaos deliberately looks in many places (JS bundles, console,
storage, API responses), so it occasionally flags something that isn't actually a
vulnerability. Human confirmation is mandatory before delivery.

---

## 13. Exporting reports

In the **Findings** area, use the export buttons (enabled once a scan has finished):

- **Printer** → opens a print-ready, branded page → *Save as PDF*.
- **Markdown** / **HTML** / **JSON** → downloads the respective file.

Reports group repeated findings (one card per issue with an "Affected URLs" list),
include per-finding **Impact**, an evidence appendix, and a scope/methodology
section.

**Client-level (whole job) export:** go to **Jobs**, open the client's job, and use
the export buttons at the top of the job page — this covers all scans for that
client in one report.

---

## 14. Jobs, recurring scans & comparison

- **Jobs** (`/customers`) groups every scan of the same website into one job.
- Inside a job:
  - **Unique findings** — deduplicated list across all runs.
  - **Scan runs** — each run's progress log.
  - **Coverage** — OWASP/CWE coverage overview.
- On a repeat scan, Chaos automatically tags findings as **new / recurring / fixed**
  versus the previous run — ideal for a monthly-retainer service showing progress.
- Use **"Run new scan"** inside a job to re-scan with the client's details prefilled.

---

## 15. Scan history

- **History** lists every scan chronologically.
- Click any row to reload that scan's full report (findings, evidence, export).
- Useful for retrieving a past deliverable or re-exporting.

---

## 16. What the app handles automatically

You don't need to manage these, but know they exist:

- **Credential encryption at rest** — login/header material is AES-256-GCM
  encrypted in the database (requires `RULESCAN_CREDENTIAL_KEY` to be set).
- **Credential retention purge** — finished scans' stored credentials are
  automatically nulled out after a retention window (default 90 days).
- **Scope safety** — private/loopback/internal targets are blocked by default.
- **Stale-job cleanup** — hung/abandoned jobs are expired automatically.

---

## 17. Troubleshooting

| Symptom | Fix |
|---|---|
| A service isn't `Up` in `docker compose ps` | `docker compose up -d` again; check logs: `docker compose logs <service>` |
| Docker Desktop stopped mid-work | Reopen Docker Desktop, wait ~1 min; the stack auto-restarts (`restart: unless-stopped`) |
| Port 3000 already in use | Stop whatever holds port 3000, or change the port mapping in `compose.yaml` |
| "requires authorized" error on Run | Tick **Authorized** and fill **Authorized By** / **Scope Hosts** as the standard requires |
| Scan of an internal IP / private host is blocked | Expected — only public domains are scannable. Do **not** flip `RULESCAN_ALLOW_PRIVATE_TARGETS` on the real stack |
| Blank page / "can't load" right after a change | The stack may be restarting — wait a few seconds and hard-refresh (Ctrl+Shift+R) |
| A finding looks wrong | Open its Evidence tab to confirm; exclude it from the delivered report if it's a false positive |
| Scan seems stuck | Check the status bar's "Last update"; if truly stalled, **Stop** and re-run. Very large URL caps take longer |
| Browser phases (DOM XSS / runtime signals) produce nothing | They degrade gracefully if the browser stack is unavailable; the rest of the scan is unaffected |

---

## 18. Updating the app (lead only)

To deploy new code:

```bash
git pull
docker compose build backend worker frontend
docker compose up -d
```

CI (GitHub Actions) runs `cargo check/clippy/test` on both Rust crates plus
`tsc`/lint/build on the frontend for every push and PR — a green CI means the build
is sound before you rebuild locally.

---

## 19. Backup & restore (lead only)

The only state that matters is the **`postgres-data` Docker volume** (all jobs,
scans, findings, encrypted credentials, audit log) and the **`.env`** — especially
`RULESCAN_CREDENTIAL_KEY`.

> ⚠️ **Losing `RULESCAN_CREDENTIAL_KEY` makes every encrypted credential column
> permanently unrecoverable.** Back it up separately and securely.

See the "Observability & Operations" section of `README.md` for `pg_dump` /
`pg_restore` commands. **An untested restore is not a real backup — test it once.**

---

## 20. Pre-delivery checklist

Before sending any report to a client:

- [ ] Written authorization on file, covering exactly the domains scanned.
- [ ] Only in-scope hosts were scanned.
- [ ] Every Critical/High reviewed against its Evidence; false positives removed.
- [ ] Impact and remediation read sensibly for the findings kept.
- [ ] Scope, customer, and "Authorized By" are correct in the report header.
- [ ] Report exported in the client's preferred format (PDF for most).
- [ ] No `.env` / secrets shared outside the team.
