# External Tool Evidence Catalog

This document explains the external tool evidence catalog added to Chaos.

The catalog turns common security tools into structured assessment evidence
sources. **Nmap and Nikto are now real scan-button engines** (`backend/src/nmap.rs`,
`backend/src/nikto.rs`) — selecting them launches a real subprocess scan through
the worker, no upload needed. Every other tool in this catalog is still
import-only: the main scan button otherwise runs the Chaos/rulescan engine or
the configured OWASP ZAP engine. Execution for those remaining tools requires a
hardened runner, per-tool guardrails, customer authorization, and audit logging.

## Purpose

Customers often already use tools such as Nmap, Nessus, Burp Suite, Nikto, or
OpenVAS. Chaos can become more valuable by treating those outputs as evidence
sources in the same assessment workflow.

The current implementation provides:

- tool catalog metadata
- risk classification
- automation classification
- standard mapping
- ISO/control hints
- dashboard report-import panel and collapsed compatibility catalog
- HTML/Markdown report sections
- report import for selected tools
- PostgreSQL persistence when importing into a stored scan
- audit event `scan.external_findings_imported` for stored-scan imports

## Main File

`frontend/lib/external-tools.ts`

This file defines:

- `EXTERNAL_TOOL_CATALOG`
- `toolEvidenceForStandard()`
- `automationLabel()`
- `riskLabel()`

`frontend/lib/evidence-import.ts`

This file parses uploaded reports/notes into Chaos `ScanFinding` objects.

`POST /api/scans/{scanId}/external-findings`

This backend endpoint appends imported findings into the selected stored scan,
dedupes against existing findings, refreshes severity counts on `scan_runs`, and
records an audit event. The Next.js proxy for it lives at
`frontend/app/api/scans/[scanId]/external-findings/route.ts`.

`backend/migrations/004_external_evidence_sources.sql`

This migration stores import-source metadata separately from findings:

- `scan_external_evidence_sources`: tool/file/count/warning/uploader metadata.
- `scan_external_evidence_findings`: maps a source to findings inserted from it.

`StoredScanReport.externalEvidenceSources`

The scan API returns persisted import sources so the dashboard and reports keep
showing source evidence after refresh/history navigation.

## Import Support Status

Implemented now:

| Tool | Current support |
| --- | --- |
| Nmap | **Live scan engine** (`engine: "nmap"`, unprivileged `-sT -Pn`) — plus XML import from `nmap -oX` output for reports run outside Chaos. |
| Nikto | **Live scan engine** (`engine: "nikto"`) — plus text/best-effort JSON-like import for reports run outside Chaos. |
| Nessus | `.nessus` XML import; imports non-info `ReportItem` findings. |
| OpenVAS / Greenbone | XML result import; imports non-info results. |
| Burp Suite | XML issue import plus best-effort JSON-like import. |
| Recon-ng | Manual evidence lines only. |
| Angry IP Scanner | Manual evidence lines only. |
| NetScan | Manual evidence lines only. |
| Wireshark | Manual evidence lines only; pcap parsing is not implemented. |
| Metasploit | Restricted manual evidence only; no execution. |
| SQLMap | Restricted manual evidence only; no execution. |
| John the Ripper | Restricted manual evidence only; no execution. |
| THC Hydra | Restricted manual evidence only; no execution. |
| Hping3 | Restricted manual evidence only; no execution. |

The upload control intentionally exposes only structured report formats today:
Nmap, Nikto, Nessus, OpenVAS/Greenbone, and Burp Suite. Manual parsing remains
available in code as a fallback for compatible text uploads, but restricted
tools should not be presented as one-click scan choices.

Manual evidence line format:

```text
severity | title | target-or-url | evidence | remediation
```

Example:

```text
high | Exposed RDP service | 10.0.0.5:3389 | Nmap confirmed open RDP on internet-facing host | Restrict RDP behind VPN and enforce MFA
```

Imported findings are persisted when the workbench has a stored scan loaded.
They are inserted into `scan_findings`, included in refreshed finding counts,
risk scoring, history, and HTML/Markdown export. Source metadata is also stored
so reports can show which tool/file supplied the evidence and how many findings
were submitted versus inserted after dedupe. If no stored scan is loaded, imports
still work as temporary client-side report findings for quick triage.

## Automation Levels

### Live engine

Actually launched from the scan button as a controlled subprocess in the
worker, with the same scope/authorization checks as every other engine.

Examples:

- Nmap (`-sT -Pn` unprivileged connect scan)
- Nikto

### Connector candidate

Good future target for import/API connector work.

Examples:

- Nessus
- OpenVAS / Greenbone

These should be implemented as report imports or controlled runners first, not
as unrestricted shell execution.

### Manual evidence

Useful evidence source, but usually best handled by analyst upload/manual
attachment.

Examples:

- Burp Suite
- Recon-ng
- Angry IP Scanner
- NetScan
- Wireshark

### Restricted manual

High-risk tools that should not be launched automatically from the product UI.

Examples:

- Metasploit Framework
- SQLMap
- John the Ripper
- THC Hydra
- Hping3

These require explicit authorization, operator control, isolated execution, and
customer-approved test windows.

## Product Rule

Do not add one-click execution for exploitation, brute force, packet crafting, or
password cracking tools.

Safe implementation path:

1. Import report files first. - partially done for Nmap, Nikto, Nessus, OpenVAS, and Burp.
2. Normalize findings/evidence. - partially done in `frontend/lib/evidence-import.ts`.
3. Persist imported evidence in PostgreSQL. - done for stored scans via `scan_findings`.
4. Add customer authorization metadata.
5. Add audit logs. - done for stored-scan imports; extend to future runners/connectors.
6. Add isolated runner only for low/medium-risk tools. - done for Nmap/Nikto (subprocess in the worker, `authorized=true` enforced server-side, no extra container capabilities needed).
7. Keep high-risk tools manual-only unless the product has a proper operator
   workflow and legal authorization records.

## Standards Mapping

Each tool maps to one or more assessment standards:

- `baseline_hygiene`
- `client_acceptance`
- `iso27001_evidence`
- `owasp_dast`
- `authenticated_workflow`
- `release_gate`

The selected standard drives which tools appear in the dashboard and reports.

## ISO 27001 Evidence Use

The catalog is especially useful for the ISO 27001 Evidence Pack.

Examples:

- Nmap/Nessus/OpenVAS support technical vulnerability evidence.
- Nikto supports web configuration evidence.
- Burp Suite supports application security testing evidence.
- Wireshark can support protocol/security validation evidence.
- Restricted tools can support controlled validation, but only with explicit
  authorization and manual operator control.

This supports audit readiness. It does not certify ISO/IEC 27001 compliance.

## Current Persistence Model

Current persistence uses normal scan findings plus source metadata:

```text
scan_external_evidence_sources
  id
  scan_id
  tool_id
  tool_name
  file_name
  submitted_finding_count
  inserted_finding_count
  warning_count
  warnings
  created_by
  created_at

scan_external_evidence_findings
  source_id
  finding_id
```

Future backend support should add content hashes, raw attachment/object storage,
authorization-window metadata, and API/runner source types.

## Manual Test Checklist

1. Open `/`.
2. Change `Testing Standard`.
3. Confirm the `Report Import` panel and collapsed compatibility catalog update.
4. Select `ISO 27001 Evidence Pack`.
5. Confirm the panel includes Nmap, Nessus/OpenVAS, Burp Suite, Nikto, and other
   mapped tools.
6. Load a stored scan, upload a supported external report, refresh the page, and
   confirm imported findings remain present in the scan.
7. Export HTML/Markdown and confirm imported evidence appears only when an
   external report has actually been uploaded.
