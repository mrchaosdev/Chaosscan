# Assessment Standards Notes

This document explains the customer-facing assessment standard layer. It is
designed to make Chaos behave less like an ad-hoc scanner and more like a
repeatable testing product with enforced workflow gates.

## Product Intent

Customers should not need to know every scanner option. They should choose a
testing standard, fill the required scope fields, and let the workbench enforce
the minimum process.

The standards layer provides:

- predefined assessment profiles
- automatic scan configuration defaults
- preflight blocking when required customer/process fields are missing
- a dashboard standard gate: `Pass`, `Review`, or `Fail`
- report checklist output for customer evidence

This is currently frontend-enforced. It does not change backend schema, worker
behavior, rule execution, or stored scan data.

## Main Files

- `frontend/lib/standards.ts`
  - Defines all standards.
  - Defines defaults and requirements.
  - Runs preflight validation.
  - Builds report/dashboard checklist output.

- `frontend/app/page.tsx`
  - Adds the `Testing Standard` selector.
  - Applies standard defaults to scan settings.
  - Blocks scan submission when the selected standard is not satisfied.
  - Shows the `Assessment Standard` gate panel.
  - Adds standard output to HTML and Markdown exports.

- `frontend/app/globals.css`
  - Styles the standard selector, preflight warnings, gate panel, and checklist.

## Current Standards

### Baseline Hygiene

Safe passive baseline for early customer discovery.

- passive checks
- 20 URL cap
- no authorization requirement
- no scope host requirement

### Client Acceptance

Default customer-ready workflow.

- Chaos engine
- active checks
- 50 URL cap
- requires authorized scope confirmation
- requires `Authorized By`
- requires at least one scope host

### ISO 27001 Evidence Pack

Technical evidence pack for ISO/IEC 27001:2022 ISMS reviews.

- Chaos engine
- active checks
- 75 URL cap
- requires authorization metadata
- requires scope hosts
- emits a control evidence map in dashboard and reports

Mapped evidence areas:

- `A.8.8` Management of technical vulnerabilities
- `A.8.9` Configuration management
- `A.8.26` Application security requirements
- `A.8.28` Secure coding
- `A.8.29` Security testing in development and acceptance

Important: this pack does not certify ISO 27001 compliance. It creates technical
evidence that can support an ISMS audit folder. The customer still needs the
management system: scope, risk assessment, Statement of Applicability, policy,
ownership, remediation process, acceptance records, internal audit, and auditor
review.

### OWASP DAST

More explicit OWASP-style web DAST workflow.

- Chaos engine
- active checks
- 75 URL cap
- requires authorization metadata
- requires scope hosts

### Deep DAST

Broader Chaos active coverage for targets where the analyst wants deeper route
coverage without switching to ZAP.

- Chaos engine
- active checks
- 150 URL cap
- requires authorization metadata
- requires scope hosts
- uses route mining from links, form actions, sitemap/robots, OpenAPI schemas,
  embedded JavaScript/API strings, and optional Playwright browser-assisted
  route discovery when the backend/worker host has browser discovery enabled

The browser step is best-effort and side-effect cautious: it renders and
navigates same-origin GET routes, records DOM/network/form-action URLs, then
feeds those URLs back into the Chaos crawler and active checks. If Playwright is
not installed, Deep DAST falls back to the HTTP crawler and static route mining.

### Authenticated Workflow

For session-aware/customer portal testing.

- Chaos engine
- active checks
- 35 URL cap
- requires authorization metadata
- requires scope hosts
- requires custom headers or login flow input

Stored scan responses intentionally do not expose secrets. Because of that,
loaded historical reports can only infer authenticated readiness. The live form
state is more accurate immediately after configuring/running a scan.

### Release Gate

Strict pre-release gate.

- Chaos engine
- active checks
- 100 URL cap
- requires authorization metadata
- requires scope hosts
- fails if critical or high findings remain

## Preflight Enforcement

`validateStandardPreflight()` runs before the scan job is submitted.

It blocks submission when required fields are missing, for example:

- active standard without `authorized`
- missing `Authorized By`
- missing scope hosts
- URL cap below the standard minimum
- authenticated workflow without headers or login config

Note: standards no longer hard-block engine choice (fixed 2026-07-10) — every
standard defaults to the Chaos engine, but picking ZAP/Nmap/Nikto instead is
allowed for any standard rather than being rejected outright. Those engines
just don't count toward the "active coverage" checklist item unless they're
inherently active (ZAP/Nmap/Nikto all are), and their narrower rule coverage
still shows up in the resulting checklist/evidence controls.

The user sees the first blocking issue in the command bar and the scan is not
queued.

## Dashboard Gate

`buildStandardChecklist()` turns a scan report into checklist controls. Each
control is:

- `pass`
- `warn`
- `fail`

The final decision is:

- `Fail` if any check fails
- `Review` if no checks fail but at least one warns
- `Pass` only when all checks pass

The gate is a workflow quality indicator. It does not mean the target is secure.
It means the scan/report satisfied the selected testing process.

## Report Output

HTML and Markdown exports include:

- selected standard
- gate decision
- checks met count
- per-check status and detail
- optional control evidence map for standards such as ISO 27001
- external tool evidence sources for the selected standard

This gives customers a repeatable acceptance artifact: the report can show not
only findings, but also whether the scan followed the agreed process.

## Known Limits

- Standards are frontend-only.
- Selected standard is not persisted in PostgreSQL.
- Historical scans default to the current UI-selected standard when exported.
- Auth material is not returned by the backend, so historical authenticated
  standard checks may only be inferred.
- Standards do not yet map rule-level coverage to formal OWASP ASVS/NIST/PCI
  controls.

## Future Backend Shape

Persist standards once this becomes a production workflow:

```text
scan_runs
  assessment_standard_id
  standard_gate_decision

scan_standard_checks
  scan_id
  check_id
  label
  status
  detail
  created_at
```

Backend persistence would allow:

- historical reports to reproduce the exact selected standard
- customer-specific standard templates
- audit trails for preflight decisions
- API consumers to enforce release gates in CI/CD

## Test Checklist

Run from `frontend/`:

```powershell
npm run lint
npx tsc --noEmit
npm run build
```

Manual smoke:

1. Open `/`.
2. Change `Testing Standard`.
3. Confirm scan settings update automatically.
4. Try `Client Acceptance` without scope hosts and confirm scan is blocked.
5. Add `Authorized By` and `Scope Hosts`, then run or load a scan.
6. Confirm the `Assessment Standard` gate panel updates.
7. Export HTML/Markdown and confirm the standard checklist appears.
