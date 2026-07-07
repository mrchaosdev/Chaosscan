# Risk Intelligence Notes

This document explains the frontend-only risk intelligence layer added on top of
existing scan reports. It is intentionally lightweight: it does not change the
scanner, backend API, database schema, or finding generation logic.

## Purpose

The scanner already returns pages and findings. The risk intelligence layer turns
that raw output into demo/client-facing triage signals:

- a normalized risk score from 0 to 100
- a risk level: `Clean`, `Low`, `Medium`, `High`, or `Critical`
- top priority findings
- evidence readiness counts
- affected URL counts
- next action guidance
- validation labels per finding
- remediation priority guidance per finding

The goal is to make the workbench feel closer to a commercial DAST dashboard
without taking on backend migration risk.

## Main Files

- `frontend/lib/risk.ts`
  - Pure helper module.
  - No React dependency.
  - No network calls.
  - Consumes `ScanFinding[]` and optional `ScannedPage[]`.

- `frontend/app/page.tsx`
  - Uses `buildRiskSnapshot()` for the main dashboard panel.
  - Adds the `Risk Score` metric card.
  - Adds the `Risk Snapshot`, `Top Priorities`, and `Next Actions` panel.
  - Adds validation and priority guidance in the Inspector.
  - Adds risk content to generated HTML and Markdown reports.

- `frontend/app/history/page.tsx`
  - Uses `riskFromCounts()` to show risk badges from summary rows.
  - This avoids fetching full findings for every history row.

- `frontend/app/globals.css`
  - Adds dashboard/report UI styling for risk panels and badges.
  - Keeps the style aligned with existing severity colors and flat panel layout.

## Scoring Model

The score is calculated in `frontend/lib/risk.ts` with simple severity weights:

```text
critical = 28
high     = 16
medium   = 7
low      = 2
info     = 1
```

Additional score modifiers:

- affected URL spread adds up to 10 points
- a small crawl-coverage bump is added when crawled pages exist and there are
  medium-or-higher findings
- final score is capped at 100

Risk level rules:

- any critical finding means `Critical`
- any high finding means `High`
- any medium finding means `Medium`
- low/info findings mean `Low`
- no findings means `Clean`

The score is for triage and reporting polish. It is not a formal CVSS score and
should not be presented as one.

## Validation Labels

`validationLabel()` is intentionally conservative:

- request + response evidence -> `Request/response captured`
- response only -> `Response evidence captured`
- request only -> `Request evidence captured`
- high-confidence heuristic -> `High-confidence heuristic`
- otherwise -> `Needs analyst validation`

Important: a validation label is not the same as proof of exploitability. It only
describes how much evidence the scanner captured for analyst review.

## History Risk Badges

The history page only has summary counts, not full finding payloads. It therefore
uses `riskFromCounts()` instead of `buildRiskSnapshot()`.

This means history badges do not include:

- affected URL spread
- evidence readiness
- top finding ordering

That is acceptable because the history page is a quick selector, not the full
analysis view.

## Report Export

HTML and Markdown exports now include:

- risk score and label
- risk summary
- evidence readiness
- affected URLs
- priority actions
- per-finding validation labels
- per-finding priority guidance

The HTML export is generated in `renderHtmlReport()` in `frontend/app/page.tsx`.
The Markdown export is generated in `renderMarkdownReport()` in the same file.

## Known Limits

- Risk is currently computed client-side only.
- Risk score is not stored in PostgreSQL.
- Risk score is not part of the backend API response.
- Scoring does not yet consider asset criticality, authentication context,
  exploit confirmation, recurrence, or business impact.
- Top priorities are sorted by severity first, then evidence strength.

If this becomes part of a multi-user/product workflow, move risk computation into
the backend and persist a scan-level risk snapshot.

## Future Backend Shape

A future persisted model could look like:

```text
scan_risk_snapshots
  scan_id
  score
  level
  affected_urls
  evidence_ready
  critical_count
  high_count
  medium_count
  low_count
  info_count
  summary
  created_at
```

At that point, frontend pages should prefer backend-provided risk values and only
fall back to `frontend/lib/risk.ts` for older scans.

## Test Checklist

Run from `frontend/`:

```powershell
npm run lint
npx tsc --noEmit
npm run build
```

Manual smoke:

1. Start the frontend.
2. Open `/`.
3. Run or load a completed scan.
4. Confirm the Risk Score card updates.
5. Confirm Top Priorities selects a finding in the Inspector.
6. Confirm History shows a Risk badge.
7. Export Markdown or HTML and confirm risk summary/actions appear.
