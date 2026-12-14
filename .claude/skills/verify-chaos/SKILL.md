---
name: verify-chaos
description: Launch an isolated Chaos stack (throwaway Postgres, Rust backend and worker, Next.js frontend, a login-protected target site) and drive the web UI the way an analyst does to prove a change works, with screenshots, ARIA snapshots and database checks as evidence. Use after changing scans, targets, auth profiles, the job queue or any frontend page, or when asked to run, demo or verify Chaos.
---

# Verify Chaos

Chaos is a web security assessment workbench. Analysts use the Next.js UI. The UI proxies to the Rust backend, which queues scan jobs in Postgres, and a Rust worker runs them. This skill starts a private copy of all of that, plus a small target site to scan. It never touches the developer's own database or servers.

Every command runs from the repo root:

```
node .claude/skills/verify-chaos/scripts/chaos-verify.mjs <command>
```

## Launch

```
node .claude/skills/verify-chaos/scripts/chaos-verify.mjs up            # builds backend, worker and frontend first (3-6 min)
node .claude/skills/verify-chaos/scripts/chaos-verify.mjs up --no-build # reuse existing builds (about 15 s)
```

`up` does the following:

- Runs `cargo build` for `backend` and `worker`, then `next build`.
- Creates a new Postgres cluster with `initdb` in the run folder, starts it on a free port, and creates database `rulescan`. The backend applies migrations on boot.
- Starts the target app, the backend, the worker, and `next start`, each on a free port.
- Waits until each one is usable:
  - backend `/api/health` reports `database: ok`
  - frontend `/login` returns 200
  - target app `/__stats` answers
  - the worker has written its log

Ready is the line `ready. Next: doctor`. The JSON above that line gives the run id, the URLs, the admin password (random for each run) and the evidence folder. `env` prints the same JSON again later.

The stack runs with:

- `RULESCAN_ALLOW_PRIVATE_TARGETS=true`
- worker engines `rulescan` only
- a 2 s heartbeat and an 8 s stale window, so lost-worker recovery shows within seconds
- DOM-XSS, runtime-signal and browser-discovery probes off
- a random `RULESCAN_CREDENTIAL_KEY`, so auth profiles work
- a 120 s per-check timeout (production default is 20 s), so `bench` measures every detector to completion

Two runs can be up at once, because every port and data folder belongs to its run. Do not run two `up` builds at the same time: they both write `frontend/.next` and the cargo `target` folders. Start the second one with `--no-build`. `next build` writes `frontend/.next`, which a developer's `next dev` also uses (Next 16 keeps dev output in `.next/dev`, so the two do not collide).

Requirements:

- PostgreSQL binaries (`initdb`, `pg_ctl`, `createdb`, `psql`, `pg_isready`). The script finds them on PATH or under `C:/Program Files/PostgreSQL/*/bin` or `/usr/lib/postgresql/*/bin`. Override with `CHAOS_PG_BIN`.
- Cargo.
- Node.
- Playwright from the root `node_modules`. Journeys try bundled Chromium, then Edge, then Chrome. Force one with `CHAOS_BROWSER_CHANNEL=msedge`.

## Doctor

```
node .claude/skills/verify-chaos/scripts/chaos-verify.mjs doctor
```

Read-only. It exits non-zero if anything fails. It checks:

- every process this run started is alive
- Postgres accepts connections
- backend health and its database
- the backend accepts **this run's** internal token, so the port is ours and not another backend's
- the admin can sign in through the frontend
- the target app answers

The output includes the git revision the run was built from. Run `doctor` first whenever anything looks off. If `doctor` fails, read the logs in the run's `logs` folder (`env` prints the path) before you retry. Never drive a stack this skill did not start.

## Drive

Journeys are Playwright scripts that use the real UI with stable handles: labels, button names, titles and headings. They run through:

```
node .claude/skills/verify-chaos/scripts/chaos-verify.mjs journey <name>
```

| Journey | Proves |
| --- | --- |
| `login` | Protected pages redirect, a wrong password is refused, and the admin session works |
| `auth-profile` | Save a login profile, check it (valid and wrong password), confirm the password is encrypted and never returned |
| `target-scan` | Save a target with an auth profile, scan it from the row, and the report completes. The crawl reached `/account` with a session |
| `worker-recovery` | Kill the worker mid-scan. A new worker requeues the job and finishes it on attempt 2 |

### Scanner accuracy (`bench`)

```
node .claude/skills/verify-chaos/scripts/chaos-verify.mjs bench   # BENCH_REPEATS=2 to check stability
```

It starts two apps and runs an authorized active scan against each:

- `scripts/bench/safe-app.mjs` is hardened but full of classic scanner bait: a soft-404 catch-all, safely escaped reflections, any HTTP method answered with 200, a public CORS API, public sequential ids, an echoing account API, and latency jitter. Every non-info finding on it is a **false positive**.
- `scripts/bench/vuln-app.mjs` has one provable vulnerability per entry in its `EXPECTED` list (shell and PHP are emulated, never executed). Every missing rule is a **miss**.

The output gives errors, timed-out checks, pages crawled, false positives and misses. It exits 0 only when all of them are zero. Run it after changing any detector in `backend/src/scanner/`. When you fix a false positive, first add bait for it to `safe-app.mjs` and a real twin to `vuln-app.mjs`, so the fix cannot pass by turning the detector off. Details are in `features/scanner-accuracy.md`.

Journeys reuse what earlier journeys created (`Verify alice`, `Verify target app`), so you can run them in any order and run them again. See `features/` for each feature's user paths, the exact steps and the gotchas. To cover a new feature, add `scripts/journeys/<name>.mjs` using `journey()` from `lib.mjs`, and add a `features/<name>.md`.

The other commands:

- `bench` scores false positives and misses (see above).
- `sql "<query>"` runs read-only SQL against the run's database. It is enforced with `default_transaction_read_only`.
- `worker kill` hard-kills the worker process tree.
- `worker start` starts a replacement worker.

The target app is `scripts/target-app.mjs`. Its routes:

- `/login`: a form with CSRF token `t0k3n`. Accounts are `alice`/`hunter2` and `bob`/`swordfish`. A wrong password shows "Invalid password".
- `/account` and `/account/orders`: require the session cookie.
- `/api/me`: requires header `x-api-key: k-123`.
- `/slow/<n>`: a chain of pages that each take 1.5 s.
- `/__stats`: counts authenticated hits.

## Evidence

Each journey writes to `<tmp>/chaos-verify/evidence/<runId>/<journey>/`. `<tmp>` is `os.tmpdir()`; on Windows that is `%LOCALAPPDATA%\Temp`. The folder holds:

- `steps.json`: each step with its observed values, plus `ok`, the git revision and any page errors
- a `.png` screenshot and an `.aria.txt` ARIA snapshot at each checkpoint
- `db-*.json` and `api-*.json`: side effects read back from Postgres and the API
- `failure.png` and `failure.aria.txt` when a step fails

The proof standard:

- Drive the real user path. Never use test-only endpoints, never call the backend directly in place of the UI, and do not mock.
- Capture both the action and the state that results from it.
- Check side effects (database rows, the target app's hit counter, ciphertext stored instead of secrets) as well as the screen.
- Report a journey as passed only when it exits 0 and its `steps.json` says `"ok": true`.

## Cleanup

```
node .claude/skills/verify-chaos/scripts/chaos-verify.mjs down
```

`down` kills only the process trees whose PIDs this run recorded, and stops its Postgres with `pg_ctl stop`. It copies the logs into the evidence folder, then deletes the run folder, including the database. Evidence stays at `<tmp>/chaos-verify/evidence/<runId>/`. Run `down` after every attempt, including failed ones. `--run-id <id>` targets an older run. Never kill by process name: a developer may have their own `rulescan-backend`, `node` or `postgres` running.

## Helpers

- `scripts/chaos-verify.mjs`: launch, doctor, sql, worker, journey, env, down. Run state lives in `<tmp>/chaos-verify/runs/<runId>/state.json`, and `<tmp>/chaos-verify/current` names the default run.
- `scripts/journeys/lib.mjs`: `journey(feature, body)` gives `page`, `step`, `capture`, `record`, `sql`, `expect`, `signIn`, `choose` (for the custom `Select` listbox) and `targetStats`. `ensureProfile` creates a login profile through the UI.
- `scripts/target-app.mjs`: the scan target described above.
