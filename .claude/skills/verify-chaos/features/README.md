# Chaos verification map

This folder is the maintained source for verifying what a Chaos analyst can do in the browser. Read this index before driving the app, then use the matching feature file as the recipe.

## Baseline preconditions

- Start a stack with `node .claude/skills/verify-chaos/scripts/chaos-verify.mjs up` from the repo root.
- `doctor` exits 0 and shows the git revision under test.
- Drive only the run that `up` printed. The frontend URL, admin password and evidence folder come from `env`.
- The target app for this run is up. Scan only that host, never an outside site.

## Driving conventions

- Run every recipe through `chaos-verify.mjs journey <name>`. Journeys sign in through `/login` as `admin`.
- Use labels, button names, `title` attributes and headings as handles. Open custom selects through `choose(<aria-label>, <option>)`.
- Journeys create fixtures named `Verify …` and reuse them, so running one again is safe.
- Read side effects with `chaos-verify.mjs sql "<query>"`, which is read-only.

## Proof and skip reporting

- A feature is proven only when its journey exits 0 and its `steps.json` has `"ok": true`.
- UI proof is a screenshot plus an ARIA snapshot. Mutation proof is a second, read-only view: a database row, a reload, or the target app's hit counter.
- Report a path you could not reach with the command you ran and the precondition that was missing. Never report a path as verified because a different entry point worked.

## Feature entry contract

Each feature file has an H1 title and one paragraph, then these four H2 sections in order: `Sub-features`, `How to get to it (user POV)`, `Driving it with chaos-verify`, `Gotchas`.

## Features

- [Sign in](./login.md): the admin login gate on every page and every API proxy.
- [Auth profiles](./auth-profiles.md): saved, encrypted credentials and the sign-in check.
- [Targets](./targets.md): saved sites in a job, scanned again with one click, including authenticated scans.
- [Scan from the home page](./quick-scan.md): a one-off scan from the Findings page form.
- [Lost-worker recovery](./worker-recovery.md): a job survives its worker dying mid-scan.
- [Scanner accuracy](./scanner-accuracy.md): findings are real (no false positives on a hardened app) and real bugs are found.
