# External Tool Evidence Catalog (removed 2026-07-10)

This document used to describe a "Report Import" UI panel on the main scan
page: a catalog of external security tools (Nmap, Nikto, Nessus, OpenVAS,
Burp Suite, and several restricted/manual-only tools) plus an upload control
that parsed a report file into `ScanFinding`s and persisted them against a
stored scan.

**The panel and its supporting frontend code were removed** (product owner:
Chaos is an internal tool used with its own native/ZAP/Nmap/Nikto engines —
nobody on the team runs a separate external tool and uploads its report, so
the panel was pure clutter). Removed:

- `frontend/lib/external-tools.ts` (the tool catalog, risk/automation labels)
- `frontend/lib/evidence-import.ts` (the report parser)
- `frontend/app/api/scans/[scanId]/external-findings/route.ts` (the Next.js
  proxy route — no longer reachable from the UI)
- The "Report Import" section in `frontend/app/page.tsx`

**Deliberately NOT removed** (still needed to correctly display evidence
imported before this removal, and low-risk to leave in place):

- The Rust backend endpoint `POST /api/scans/{scan_id}/external-findings`
  (`backend/src/api/handlers.rs`) — still works if called directly, just has
  no UI path to it anymore.
- `backend/migrations/004_external_evidence_sources.sql` and the
  `scan_external_evidence_sources`/`scan_external_evidence_findings` tables —
  historical import records live here.
- `StoredScanReport.externalEvidenceSources` and the "Imported Evidence
  Summary" section in `frontend/lib/report.ts`'s report renderers — a scan
  that has old imported evidence attached still shows it correctly in
  exported reports; this is a pure read path, unaffected by the removal.

If external-tool report import is ever wanted again, the backend half is
still there — only the frontend catalog/parser/UI would need to be rebuilt.
