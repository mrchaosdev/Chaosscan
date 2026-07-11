import {
  buildRiskSnapshot,
  remediationPriority,
  type RiskLevel,
  validationLabel,
} from "@/lib/risk";
import {
  buildStandardChecklist,
  type AssessmentStandardId,
} from "@/lib/standards";
import { cvssLabel, cweFor, impactFor, owaspFor } from "@/lib/taxonomy";
import type { ScanReport, StoredScanReport } from "@/lib/types";

export type ExternalEvidenceSummary = {
  id: string;
  toolName: string;
  fileName: string;
  submittedFindingCount: number;
  insertedFindingCount: number;
  warningCount: number;
  importedAt: string;
};

const severityOrder: Record<string, number> = {
  critical: 5, high: 4, medium: 3, low: 2, info: 1
};

const REPORT_SEV: Record<string, { fg: string; bg: string; label: string }> = {
  critical: { fg: "#FF5252", bg: "#FF52521A", label: "Critical" },
  high:     { fg: "#FF9100", bg: "#FF91001A", label: "High" },
  medium:   { fg: "#FFD600", bg: "#FFD6001A", label: "Medium" },
  low:      { fg: "#29B6F6", bg: "#29B6F61A", label: "Low" },
  info:     { fg: "#79C0FF", bg: "#79C0FF1A", label: "Info" }
};

const REPORT_PASS = { fg: "#00E676", bg: "#00E6761A" };
const REPORT_LINK = "#79C0FF";

type ReportFindingGroup = {
  id: string;
  representative: import("@/lib/types").ScanFinding;
  urls: string[];
  instances: import("@/lib/types").ScanFinding[];
};

/**
 * One rule can legitimately fire on many URLs (e.g. a site-wide missing CSP
 * header matches on every crawled page). Exported reports used to list one
 * full block per (rule, URL) pair, so a single real issue on a 27-page site
 * turned into 27 near-identical blocks -- confirmed against a real report
 * (lumens.fun, 2026-07-10) where CSP/Server-Version/Cache-Control each
 * showed up 26-27 times. Groups by rule id instead, same key the Jobs
 * dashboard already groups by (`customers/[id]/page.tsx`'s `FindingGroup`),
 * so the "affected URLs" count here matches what that view already shows.
 */
function groupFindingsForReport(
  findings: import("@/lib/types").ScanFinding[]
): ReportFindingGroup[] {
  const order: string[] = [];
  const byId = new Map<string, import("@/lib/types").ScanFinding[]>();
  for (const finding of findings) {
    if (!byId.has(finding.id)) {
      byId.set(finding.id, []);
      order.push(finding.id);
    }
    byId.get(finding.id)!.push(finding);
  }
  return order.map((id) => {
    const instances = byId.get(id)!;
    const urls = Array.from(new Set(instances.map((f) => f.url)));
    return { id, representative: instances[0], urls, instances };
  });
}

export function downloadBlob(blob: Blob, filename: string) {
  const url    = URL.createObjectURL(blob);
  const anchor = document.createElement("a");
  anchor.href  = url;
  anchor.download = filename;
  anchor.click();
  URL.revokeObjectURL(url);
}

export function renderHtmlReport(
  report: ScanReport,
  scan: StoredScanReport | null,
  opts: {
    autoPrint?: boolean;
    standardId?: AssessmentStandardId;
    hasAuthMaterial?: boolean;
    externalEvidenceSources?: ExternalEvidenceSummary[];
  } = {}
) {
  // Severity chips/bar summarize *unique* issues (one rule = one count,
  // however many URLs it hit) so they stay consistent with the grouped
  // finding list below -- riskSnapshot below intentionally still scores off
  // every raw instance, since a header missing on 27 pages is genuinely
  // riskier than on 1, even though it's reported as a single finding.
  const groups = groupFindingsForReport(
    [...report.findings].sort((a, b) => (severityOrder[b.severity] ?? 0) - (severityOrder[a.severity] ?? 0))
  );
  const order = ["critical", "high", "medium", "low", "info"] as const;
  const counts = order.reduce<Record<string, number>>((acc, s) => {
    acc[s] = groups.filter((g) => g.representative.severity === s).length;
    return acc;
  }, {});
  const total = groups.length;
  const riskSnapshot = buildRiskSnapshot(report.findings, report.pages);
  const riskColors: Record<RiskLevel, string> = {
    clean: REPORT_PASS.fg,
    low: REPORT_SEV.low.fg,
    medium: REPORT_SEV.medium.fg,
    high: REPORT_SEV.high.fg,
    critical: REPORT_SEV.critical.fg
  };
  const riskLabel = riskSnapshot.level === "clean" ? "CLEAN" : riskSnapshot.label.toUpperCase();
  const riskColor = riskColors[riskSnapshot.level];
  const standardChecklist = buildStandardChecklist(
    opts.standardId ?? "client_acceptance",
    report,
    scan,
    { hasAuthMaterial: opts.hasAuthMaterial }
  );
  const importedEvidence = opts.externalEvidenceSources ?? [];

  let host = report.target;
  try { host = new URL(report.target).hostname; } catch { /* keep raw */ }

  const fmtDate = (iso?: string) => {
    if (!iso) return "—";
    const d = new Date(iso);
    return isNaN(d.getTime()) ? "—" : d.toUTCString().replace("GMT", "UTC");
  };

  const bar = total === 0
    ? `<div style="height:10px;border-radius:999px;background:${REPORT_PASS.bg}"></div>`
    : `<div style="display:flex;height:10px;border-radius:999px;overflow:hidden;background:#2C3242">` +
      order.filter((s) => counts[s] > 0).map((s) =>
        `<div style="width:${(counts[s] / total) * 100}%;background:${REPORT_SEV[s].fg}"></div>`
      ).join("") + `</div>`;

  const chips = order.map((s) => `
      <div style="flex:1;min-width:96px;border:1px solid #e6ebf1;border-radius:10px;padding:14px 16px;text-align:center;background:${counts[s] > 0 ? REPORT_SEV[s].bg : "#fff"}">
        <div style="font-size:10px;letter-spacing:1.5px;text-transform:uppercase;font-weight:700;color:${REPORT_SEV[s].fg}">${REPORT_SEV[s].label}</div>
        <div style="font-size:26px;font-weight:800;margin-top:4px;color:${counts[s] > 0 ? REPORT_SEV[s].fg : "#c3cad3"}">${counts[s]}</div>
      </div>`).join("");

  const MAX_URLS_SHOWN = 15;
  const findingCards = groups.length === 0
    ? `<div style="border:1px solid ${REPORT_PASS.fg};background:${REPORT_PASS.bg};border-radius:10px;padding:22px;text-align:center;color:${REPORT_PASS.fg};font-weight:600">No security issues were detected during this scan.</div>`
    : groups.map((group, i) => {
      const f = group.representative;
      const sv = REPORT_SEV[f.severity] ?? REPORT_SEV.info;
      const refs = (f.references ?? []).length
        ? `<div class="fld"><div class="lbl">References</div><div style="font-size:12px;color:${REPORT_LINK};word-break:break-all">${f.references.map((r) => escapeHtml(r)).join(" · ")}</div></div>`
        : "";
      const impact = impactFor(f.id);
      const impactField = impact
        ? `<div class="fld"><div class="lbl">Impact</div><div class="val">${escapeHtml(impact)}</div></div>`
        : "";
      const urlField = group.urls.length === 1
        ? `<div class="fld"><div class="lbl">URL</div><div class="val" style="word-break:break-all">${escapeHtml(group.urls[0])}</div></div>`
        : `<div class="fld"><div class="lbl">Affected URLs (${group.urls.length})</div><div class="val" style="word-break:break-all">${group.urls.slice(0, MAX_URLS_SHOWN).map((u) => escapeHtml(u)).join("<br/>")}${group.urls.length > MAX_URLS_SHOWN ? `<br/>…and ${group.urls.length - MAX_URLS_SHOWN} more` : ""}</div></div>`;
      return `
      <div class="card">
        <div class="cardHead" style="background:${sv.fg}">
          <span>${String(i + 1).padStart(2, "0")} · ${escapeHtml(f.title)}</span>
          <span class="sevTag">${escapeHtml(f.severity)}</span>
        </div>
        <div class="cardBody">
          <div class="grid2">
            ${urlField}
            <div class="fld"><div class="lbl">Location</div><div class="val">${escapeHtml(f.location ?? "—")}${f.parameter ? " → " + escapeHtml(f.parameter) : ""}</div></div>
          </div>
          <div class="fld"><div class="lbl">Confidence</div><div class="val" style="text-transform:capitalize">${escapeHtml(f.confidence ?? "—")}</div></div>
          ${impactField}
          <div class="fld"><div class="lbl">Evidence</div><pre class="ev">${escapeHtml(f.evidence ?? "—")}</pre></div>
          <div class="fld"><div class="lbl">Remediation</div><div class="val">${escapeHtml(f.remediation ?? "—")}</div></div>
          ${refs}
        </div>
      </div>`;
    }).join("");

  const scopeRows: [string, string][] = [
    ["Customer", scan?.customerName ?? ""],
    ["Engagement", scan?.engagementName ?? ""],
    ["Authorized By", scan?.authorizedBy ?? ""],
    ["Scope Hosts", (scan?.scopeHosts ?? []).join(", ")],
    ["Authorization", scan ? (scan.authorized ? "Confirmed authorized scope" : "Not marked authorized") : ""],
    ["Methodology", `${report.options.activeChecks ? "Active + passive" : "Passive-only"} automated scan, ${report.options.engine === "zap" ? "OWASP ZAP" : "Chaos/rulescan"} engine, up to ${report.options.maxPages} pages crawled.`]
  ].filter(([, value]) => value.trim().length > 0) as [string, string][];

  const scopeSection = scopeRows.length === 0 ? "" : `
      <div class="section">
        <div class="h">Scope &amp; Methodology</div>
        <div class="stats" style="flex-direction:column;align-items:stretch;gap:10px">
          ${scopeRows.map(([label, value]) => `
            <div style="display:flex;gap:14px;font-size:12.5px;border-bottom:1px solid #eef2f6;padding-bottom:8px">
              <div style="width:140px;flex-shrink:0;color:#64748b;font-weight:700;text-transform:uppercase;font-size:10px;letter-spacing:0.5px;padding-top:2px">${escapeHtml(label)}</div>
              <div style="flex:1;word-break:break-word">${escapeHtml(value)}</div>
            </div>`).join("")}
        </div>
      </div>`;

  const controlMapSection = standardChecklist.standard.evidenceControls?.length ? `
      <div class="section">
        <div class="h">Control Evidence Map</div>
        <div class="controlMap">
          ${standardChecklist.standard.evidenceControls.map((control) => `
            <div class="controlMapCard">
              <div><span class="controlId">${escapeHtml(control.id)}</span><strong>${escapeHtml(control.label)}</strong></div>
              <p>${escapeHtml(control.evidence)}</p>
              <p class="limit"><strong>Limit:</strong> ${escapeHtml(control.limitation)}</p>
            </div>`).join("")}
        </div>
      </div>` : "";

  const importedEvidenceSection = importedEvidence.length ? `
      <div class="section">
        <div class="h">Imported Evidence Summary</div>
        <div class="importSummary">
          <div class="importSummaryRow"><span>Tool</span><span>File</span><span>Inserted/Submitted</span></div>
          ${importedEvidence.map((item) => `
            <div class="importSummaryRow">
              <strong>${escapeHtml(item.toolName)}</strong>
              <span>${escapeHtml(item.fileName)}</span>
              <span>${item.insertedFindingCount}/${item.submittedFindingCount}</span>
            </div>`).join("")}
        </div>
      </div>` : "";

  // Evidence for the representative instance only, per group -- numbered to
  // match the finding cards above, not the raw (pre-grouping) instance list.
  const evidenceEntries = groups
    .map((group, i) => ({ f: group.representative, num: i + 1 }))
    .filter(({ f }) => f.evidenceRequest || f.evidenceResponse);

  const evidenceAppendix = evidenceEntries.length === 0 ? "" : `
      <div class="section">
        <div class="h">Evidence Appendix</div>
        ${evidenceEntries.map(({ f, num }) => `
          <div class="card">
            <div class="cardHead" style="background:#2C3242">
              <span>${String(num).padStart(2, "0")} · ${escapeHtml(f.title)}</span>
            </div>
            <div class="cardBody">
              ${f.evidenceRequest ? `<div class="fld"><div class="lbl">Request</div><pre class="ev">${escapeHtml(f.evidenceRequest)}</pre></div>` : ""}
              ${f.evidenceResponse ? `<div class="fld"><div class="lbl">Response</div><pre class="ev">${escapeHtml(f.evidenceResponse)}</pre></div>` : ""}
            </div>
          </div>`).join("")}
      </div>`;

  const pageRows = report.pages.map((p) => `
      <tr>
        <td style="word-break:break-all;color:${REPORT_LINK}">${escapeHtml(p.url)}</td>
        <td style="font-weight:700;color:${p.status >= 400 ? REPORT_SEV.critical.fg : REPORT_PASS.fg}">${p.status}</td>
        <td>${escapeHtml(p.title || "—")}</td>
        <td>${p.links}</td>
        <td>${p.forms}</td>
      </tr>`).join("");

  const autoPrint = opts.autoPrint
    ? `<script>window.addEventListener('load',function(){setTimeout(function(){window.print();},250);});</script>`
    : "";

  return `<!doctype html>
<html lang="en">
  <head>
    <meta charset="utf-8">
    <meta name="viewport" content="width=device-width, initial-scale=1">
    <title>Chaos — Security Assessment · ${escapeHtml(host)}</title>
    <style>
      * { box-sizing: border-box; }
      @page { margin: 16mm; }
      body { font-family: 'Segoe UI', Arial, Helvetica, sans-serif; margin: 0; color: #0f172a; background: #f1f5f9; -webkit-print-color-adjust: exact; print-color-adjust: exact; }
      .sheet { max-width: 880px; margin: 0 auto; background: #fff; }
      .noprint { position: sticky; top: 0; display: flex; justify-content: flex-end; gap: 10px; padding: 12px 16px; background: #0B0F19; }
      .noprint button { font: inherit; font-weight: 700; font-size: 13px; border: 0; border-radius: 8px; padding: 9px 18px; background: #00E5FF; color: #0A192F; cursor: pointer; }
      @media print { .noprint { display: none; } body { background: #fff; } }
      .cover { background: #0B0F19; color: #F0F6FC; padding: 46px 48px 40px; }
      .brand { display: flex; align-items: center; gap: 12px; }
      .mark { width: 40px; height: 40px; border-radius: 10px; background: #00E5FF1A; display: flex; align-items: center; justify-content: center; }
      .brand .name { font-size: 24px; font-weight: 800; letter-spacing: -0.5px; }
      .eyebrow { font-size: 11px; letter-spacing: 3px; text-transform: uppercase; color: #7f93a8; }
      .coverRow { display: flex; justify-content: space-between; align-items: flex-start; }
      .conf { text-align: right; font-size: 12px; color: #7f93a8; }
      .coverTarget { margin-top: 30px; padding-top: 22px; border-top: 1px solid rgba(255,255,255,0.12); }
      .coverTarget .t { font-size: 20px; font-weight: 700; color: ${REPORT_LINK}; word-break: break-all; }
      .riskPill { display: inline-block; margin-top: 16px; border-radius: 8px; padding: 8px 18px; font-weight: 800; font-size: 15px; letter-spacing: 1px; background: ${riskColor}; color: #0A192F; }
      .section { padding: 30px 48px 8px; }
      .h { font-size: 11px; letter-spacing: 2.5px; text-transform: uppercase; color: #64748b; font-weight: 700; margin-bottom: 14px; }
      .chips { display: flex; gap: 10px; flex-wrap: wrap; margin-bottom: 18px; }
      .stats { display: flex; gap: 26px; flex-wrap: wrap; background: #f8fafc; border: 1px solid #e6ebf1; border-radius: 10px; padding: 16px 22px; }
      .stats .k { font-size: 10px; letter-spacing: 1px; text-transform: uppercase; color: #64748b; }
      .stats .v { font-size: 17px; font-weight: 700; margin-top: 2px; }
      .riskInsight { display: grid; grid-template-columns: 1fr 140px 120px; gap: 10px; margin-top: 14px; }
      .riskInsight div, .nextActions span { border: 1px solid #e6ebf1; border-radius: 10px; background: #fff; padding: 12px 14px; }
      .riskInsight strong, .riskInsight span { display: block; }
      .riskInsight strong { font-size: 10px; letter-spacing: 1px; text-transform: uppercase; color: #64748b; margin-bottom: 4px; }
      .riskInsight span { font-size: 12.5px; line-height: 1.45; }
      .nextActions { display: grid; grid-template-columns: repeat(2, minmax(0, 1fr)); gap: 10px; margin-top: 10px; }
      .nextActions span { font-size: 12px; color: #0f172a; }
      .standardReport { border: 1px solid #e6ebf1; border-radius: 10px; overflow: hidden; }
      .standardReportHead { display: grid; grid-template-columns: 1fr 130px; gap: 16px; align-items: center; background: #f8fafc; padding: 16px 18px; }
      .standardReportHead span { display: block; font-size: 10px; letter-spacing: 1px; text-transform: uppercase; color: #64748b; font-weight: 700; }
      .standardReportHead strong { display: block; margin-top: 4px; font-size: 17px; }
      .standardReportHead p { margin: 6px 0 0; font-size: 12.5px; line-height: 1.45; color: #334155; }
      .standardDecision { text-align: right; }
      .standardDecision strong { color: ${standardChecklist.decision === "pass" ? REPORT_PASS.fg : standardChecklist.decision === "review" ? REPORT_SEV.medium.fg : REPORT_SEV.critical.fg}; text-transform: uppercase; }
      .standardReportChecks { display: grid; grid-template-columns: repeat(2, minmax(0, 1fr)); gap: 0; }
      .standardReportChecks div { border-top: 1px solid #e6ebf1; padding: 11px 14px; }
      .standardReportChecks div:nth-child(odd) { border-right: 1px solid #e6ebf1; }
      .standardReportChecks span { display: inline-block; min-width: 42px; margin-right: 8px; border-radius: 999px; padding: 2px 7px; font-size: 10px; font-weight: 800; text-transform: uppercase; text-align: center; }
      .standardReportChecks .pass span { background: ${REPORT_PASS.bg}; color: ${REPORT_PASS.fg}; }
      .standardReportChecks .warn span { background: ${REPORT_SEV.medium.bg}; color: ${REPORT_SEV.medium.fg}; }
      .standardReportChecks .fail span { background: ${REPORT_SEV.critical.bg}; color: ${REPORT_SEV.critical.fg}; }
      .standardReportChecks strong { font-size: 12.5px; }
      .controlMap { display: grid; gap: 12px; }
      .controlMapCard { border: 1px solid #e6ebf1; border-radius: 10px; padding: 14px 16px; page-break-inside: avoid; }
      .controlMapCard .controlId { display: inline-block; min-width: 54px; margin-right: 8px; border-radius: 999px; background: ${REPORT_SEV.info.bg}; color: ${REPORT_LINK}; padding: 3px 8px; font-size: 11px; font-weight: 800; }
      .controlMapCard strong { font-size: 13.5px; }
      .controlMapCard p { margin: 8px 0 0; font-size: 12.5px; line-height: 1.5; color: #334155; }
      .controlMapCard .limit { color: #64748b; }
      .toolMapDisclaimer { margin: 0 0 10px; color: #94a3b8; font-size: 11px; font-style: italic; }
      .toolMap { display: grid; grid-template-columns: repeat(2, minmax(0, 1fr)); gap: 12px; }
      .toolMapCard { border: 1px solid #e6ebf1; border-radius: 10px; padding: 14px 16px; page-break-inside: avoid; }
      .toolMapCard .toolGroup { display: block; font-size: 10px; letter-spacing: 1px; text-transform: uppercase; color: #64748b; font-weight: 700; margin-bottom: 4px; }
      .toolMapCard strong { font-size: 14px; }
      .toolMapCard em { display: block; margin-top: 4px; color: #64748b; font-size: 11.5px; font-style: normal; }
      .toolMapCard p { margin: 8px 0 0; font-size: 12.5px; line-height: 1.45; color: #334155; }
      .importSummary { border: 1px solid #e6ebf1; border-radius: 10px; overflow: hidden; }
      .importSummaryRow { display: grid; grid-template-columns: 150px 1fr 90px; gap: 12px; border-top: 1px solid #eef2f6; padding: 10px 14px; font-size: 12.5px; }
      .importSummaryRow:first-child { border-top: 0; background: #f8fafc; color: #64748b; font-size: 10px; font-weight: 800; letter-spacing: 1px; text-transform: uppercase; }
      .importSummaryRow strong { font-size: 12.5px; }
      .card { border: 1px solid #e6ebf1; border-radius: 10px; overflow: hidden; margin-bottom: 16px; page-break-inside: avoid; }
      .cardHead { display: flex; justify-content: space-between; align-items: center; gap: 10px; padding: 11px 18px; color: #fff; font-weight: 700; font-size: 13.5px; }
      .cardHead .sevTag { background: rgba(255,255,255,0.22); border-radius: 5px; padding: 2px 9px; font-size: 11px; text-transform: uppercase; }
      .cardBody { padding: 16px 18px; display: grid; gap: 12px; }
      .grid2 { display: grid; grid-template-columns: 1fr 1fr; gap: 12px 22px; }
      .lbl { font-size: 10px; letter-spacing: 1px; text-transform: uppercase; color: #94a3b8; margin-bottom: 3px; }
      .val { font-size: 12.5px; line-height: 1.5; }
      .ev { margin: 0; font-size: 11.5px; background: #0f172a; color: #e2e8f0; border-radius: 6px; padding: 10px 12px; white-space: pre-wrap; word-break: break-word; font-family: 'SFMono-Regular', Consolas, monospace; }
      table { width: 100%; border-collapse: collapse; font-size: 12px; }
      thead th { text-align: left; padding: 9px 12px; font-size: 10px; letter-spacing: 1px; text-transform: uppercase; color: #64748b; border-bottom: 2px solid #e6ebf1; }
      tbody td { padding: 8px 12px; border-bottom: 1px solid #eef2f6; vertical-align: top; }
      .foot { margin-top: 24px; background: #0B0F19; color: #8B949E; padding: 22px 48px; display: flex; justify-content: space-between; align-items: center; font-size: 12px; }
      .foot .cta { color: #00E5FF; font-weight: 700; }
    </style>
  </head>
  <body>
    <div class="sheet">
      <div class="noprint"><button onclick="window.print()">⬇ Save as PDF</button></div>

      <div class="cover">
        <div class="coverRow">
          <div class="brand">
            <span class="mark"><svg width="22" height="22" viewBox="0 0 24 24" fill="none" stroke="#00E5FF" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><path d="M12 22s8-4 8-10V5l-8-3-8 3v7c0 6 8 10 8 10z"/></svg></span>
            <div>
              <div class="eyebrow">Security Assessment</div>
              <div class="name">Chaos</div>
            </div>
          </div>
          <div class="conf"><div style="color:#F0F6FC;font-weight:700;margin-bottom:4px">CONFIDENTIAL</div>${fmtDate(report.startedAt)}</div>
        </div>
        <div class="coverTarget">
          <div class="eyebrow" style="margin-bottom:6px">Target</div>
          <div class="t">${escapeHtml(report.target)}</div>
          <div class="riskPill">RISK: ${riskLabel} / ${riskSnapshot.score}</div>
        </div>
      </div>

      <div class="section">
        <div class="h">Executive Summary</div>
        <div class="chips">${chips}</div>
        ${bar}
        <div class="stats" style="margin-top:18px">
          <div><div class="k">Total Findings</div><div class="v">${total}</div></div>
          <div><div class="k">Pages Crawled</div><div class="v">${report.pages.length} / ${report.options.maxPages}</div></div>
          <div><div class="k">Scan Type</div><div class="v">${report.options.activeChecks ? "Active + Passive" : "Passive"}</div></div>
          <div><div class="k">Engine</div><div class="v" style="text-transform:capitalize">${escapeHtml(report.options.engine === "zap" ? "ZAP" : "Chaos")}</div></div>
          <div><div class="k">Completed</div><div class="v" style="font-size:12px">${fmtDate(report.finishedAt)}</div></div>
        </div>
        <div class="riskInsight">
          <div><strong>Risk summary</strong><span>${escapeHtml(riskSnapshot.summary)}</span></div>
          <div><strong>Evidence ready</strong><span>${riskSnapshot.evidenceReady}/${total}</span></div>
          <div><strong>Affected URLs</strong><span>${riskSnapshot.affectedUrls}</span></div>
        </div>
        <div class="nextActions">
          ${riskSnapshot.nextActions.map((action) => `<span>${escapeHtml(action)}</span>`).join("")}
        </div>
      </div>
      <div class="section">
        <div class="h">Assessment Standard</div>
        <div class="standardReport">
          <div class="standardReportHead">
            <div>
              <span>Standard</span>
              <strong>${escapeHtml(standardChecklist.standard.label)}</strong>
              <p>${escapeHtml(standardChecklist.standard.summary)}</p>
            </div>
            <div class="standardDecision">
              <span>Gate</span>
              <strong>${escapeHtml(standardChecklist.decisionLabel)}</strong>
              <p>${standardChecklist.passed}/${standardChecklist.total} checks met</p>
            </div>
          </div>
          <div class="standardReportChecks">
            ${standardChecklist.checks.map((check) => `
              <div class="${check.status}">
                <span>${escapeHtml(check.status)}</span>
                <strong>${escapeHtml(check.label)}</strong>
              </div>`).join("")}
          </div>
        </div>
      </div>
      ${controlMapSection}
      ${importedEvidenceSection}
      ${scopeSection}
      <div class="section">
        <div class="h">Findings Detail</div>
        ${findingCards}
      </div>
      ${evidenceAppendix}
      ${report.pages.length ? `
      <div class="section">
        <div class="h">Pages Crawled (${report.pages.length})</div>
        <table>
          <thead><tr><th>URL</th><th>Status</th><th>Title</th><th>Links</th><th>Forms</th></tr></thead>
          <tbody>${pageRows}</tbody>
        </table>
      </div>` : ""}

      <div class="foot">
        <div><div class="cta">Chaos — Web Security Scanner</div><div>Automated findings. Validate before final risk acceptance.</div></div>
        <div style="text-align:right"><div style="color:#F0F6FC">${escapeHtml(host)}</div><div>${fmtDate(report.startedAt)}</div></div>
      </div>
    </div>
    ${autoPrint}
  </body>
</html>`;
}

export function renderMarkdownReport(
  report: ScanReport,
  scan: StoredScanReport | null = null,
  standardId: AssessmentStandardId = "client_acceptance",
  hasAuthMaterial = false,
  externalEvidenceSources: ExternalEvidenceSummary[] = []
) {
  const riskSnapshot = buildRiskSnapshot(report.findings, report.pages);
  const standardChecklist = buildStandardChecklist(standardId, report, scan, { hasAuthMaterial });
  const groups = groupFindingsForReport(
    [...report.findings].sort((a, b) => (severityOrder[b.severity] ?? 0) - (severityOrder[a.severity] ?? 0))
  );
  const lines = [
    "# Chaos Security Assessment Report",
    "",
    `**Target:** \`${report.target}\``,
    `**Engine:** \`${report.options.engine ?? "rulescan"}\``,
    `**Risk Score:** ${riskSnapshot.score}/100 (${riskSnapshot.label})`,
    `**Risk Summary:** ${riskSnapshot.summary}`,
    ...(report.options.activeChecks || report.options.engine === "zap"
      ? ["**Assessment note:** Active findings are automated scanner results and should be validated before final risk acceptance."]
      : []),
    `**Started:** ${report.startedAt || "n/a"}`,
    `**Finished:** ${report.finishedAt || "n/a"}`,
    `**URLs:** ${report.pages.length}`,
    `**Findings:** ${report.findings.length}${report.findings.length !== groups.length ? ` (${groups.length} unique)` : ""}`,
    "",
    "## Scope & Methodology",
    "",
    ...(scan?.customerName ? [`- **Customer:** ${scan.customerName}`] : []),
    ...(scan?.engagementName ? [`- **Engagement:** ${scan.engagementName}`] : []),
    ...(scan?.authorizedBy ? [`- **Authorized By:** ${scan.authorizedBy}`] : []),
    ...(scan?.scopeHosts?.length ? [`- **Scope Hosts:** ${scan.scopeHosts.join(", ")}`] : []),
    `- **Authorization:** ${scan ? (scan.authorized ? "Confirmed authorized scope" : "Not marked authorized") : "n/a"}`,
    `- **Methodology:** ${report.options.activeChecks ? "Active + passive" : "Passive-only"} automated scan, ${report.options.engine === "zap" ? "OWASP ZAP" : "Chaos/rulescan"} engine, up to ${report.options.maxPages} pages crawled.`,
    "",
    "## Assessment Standard",
    "",
    `- **Standard:** ${standardChecklist.standard.label}`,
    `- **Gate:** ${standardChecklist.decisionLabel}`,
    `- **Checks Met:** ${standardChecklist.passed}/${standardChecklist.total}`,
    "",
    ...standardChecklist.checks.map((check) => `- **${check.status.toUpperCase()}** ${check.label}: ${check.detail}`),
    "",
    ...(standardChecklist.standard.evidenceControls?.length
      ? [
          "## Control Evidence Map",
          "",
          ...standardChecklist.standard.evidenceControls.flatMap((control) => [
            `### ${control.id} ${control.label}`,
            "",
            `- **Evidence produced:** ${control.evidence}`,
            `- **Limit:** ${control.limitation}`,
            ""
          ])
        ]
      : []),
    ...(externalEvidenceSources.length
      ? [
          "## Imported Evidence Summary",
          "",
          "| Tool | File | Submitted | Inserted | Warnings |",
          "| --- | --- | ---: | ---: | ---: |",
          ...externalEvidenceSources.map((item) =>
            `| ${item.toolName} | ${item.fileName} | ${item.submittedFindingCount} | ${item.insertedFindingCount} | ${item.warningCount} |`
          ),
          ""
        ]
      : []),
    "## Priority Actions",
    "",
    ...riskSnapshot.nextActions.map((action) => `- ${action}`),
    "",
    "## Findings",
    ""
  ];

  if (groups.length === 0) {
    lines.push("No findings were recorded.");
    return lines.join("\n");
  }

  const MAX_URLS_SHOWN = 15;
  groups.forEach((group, index) => {
    const finding = group.representative;
    lines.push(`### ${index + 1}. ${finding.title} [${finding.severity.toUpperCase()}]`);
    lines.push("");
    lines.push(`- **Workflow:** \`${finding.workflowStatus ?? "new"}\``);
    lines.push(`- **CVSS:** ${cvssLabel(finding.severity)}`);
    if (cweFor(finding.id)) lines.push(`- **CWE:** ${cweFor(finding.id)}`);
    if (owaspFor(finding.id)) lines.push(`- **OWASP:** ${owaspFor(finding.id)}`);
    lines.push(`- **Confidence:** ${finding.confidence}`);
    lines.push(`- **Validation:** ${validationLabel(finding)}`);
    if (impactFor(finding.id)) lines.push(`- **Impact:** ${impactFor(finding.id)}`);
    if (group.urls.length === 1) {
      lines.push(`- **URL:** \`${group.urls[0]}\``);
    } else {
      lines.push(`- **Affected URLs (${group.urls.length}):**`);
      group.urls.slice(0, MAX_URLS_SHOWN).forEach((u) => lines.push(`  - \`${u}\``));
      if (group.urls.length > MAX_URLS_SHOWN) {
        lines.push(`  - ...and ${group.urls.length - MAX_URLS_SHOWN} more`);
      }
    }
    lines.push(`- **Location:** ${finding.parameter ?? finding.location}`);
    lines.push(`- **Evidence:** ${finding.evidence}`);
    lines.push(`- **Remediation:** ${finding.remediation}`);
    lines.push(`- **Priority Guidance:** ${remediationPriority(finding)}`);
    if (finding.remediationNotes) lines.push(`- **Notes:** ${finding.remediationNotes}`);
    if (finding.references.length > 0) {
      lines.push("- **References:**");
      finding.references.forEach((ref) => lines.push(`  - ${ref}`));
    }
    lines.push("");
  });

  // Evidence for the representative instance only, per group -- numbered to
  // match the finding list above, not the raw (pre-grouping) instance list.
  const evidenceEntries = groups
    .map((group, i) => ({ f: group.representative, num: i + 1 }))
    .filter(({ f }) => f.evidenceRequest || f.evidenceResponse);
  if (evidenceEntries.length > 0) {
    lines.push("## Evidence Appendix");
    lines.push("");
    evidenceEntries.forEach(({ f, num }) => {
      lines.push(`### ${num}. ${f.title}`);
      lines.push("");
      if (f.evidenceRequest) {
        lines.push("**Request:**");
        lines.push("```");
        lines.push(f.evidenceRequest);
        lines.push("```");
      }
      if (f.evidenceResponse) {
        lines.push("**Response:**");
        lines.push("```");
        lines.push(f.evidenceResponse);
        lines.push("```");
      }
      lines.push("");
    });
  }

  return lines.join("\n");
}

function escapeHtml(value: string) {
  return value
    .replaceAll("&", "&amp;").replaceAll("<", "&lt;").replaceAll(">", "&gt;")
    .replaceAll('"', "&quot;").replaceAll("'", "&#039;");
}
