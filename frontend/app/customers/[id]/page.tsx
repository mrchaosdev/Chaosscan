"use client";

import {
  AlertTriangle,
  ArrowLeft,
  CheckCircle2,
  ChevronDown,
  ChevronRight,
  Clock3,
  Crosshair,
  Download,
  FileCode2,
  FileText,
  Globe2,
  Play,
  Printer,
} from "lucide-react";
import { useEffect, useMemo, useState } from "react";
import { useParams, useRouter } from "next/navigation";
import { NavRail } from "@/components/NavRail";
import { Pagination } from "@/components/Pagination";
import { downloadBlob, renderHtmlReport, renderMarkdownReport } from "@/lib/report";
import { OWASP_LABELS, cvssLabel, cweFor, impactFor, owaspFor } from "@/lib/taxonomy";
import type {
  AggregatedFinding,
  EngagementDetail,
  ScanProgressLog,
  ScanReport,
  ScanRunSummary,
  Severity,
} from "@/lib/types";

type JobTab = "findings" | "runs" | "coverage";
type LogState = ScanProgressLog[] | "loading" | "error";

const SEV_ORDER: Record<string, number> = { critical: 5, high: 4, medium: 3, low: 2, info: 1 };
const FINDINGS_PAGE_SIZE = 25;

type FindingGroup = {
  id: string;
  title: string;
  severity: Severity;
  instances: AggregatedFinding[];
  totalOccurrences: number;
  urlCount: number;
};

export default function JobDetailPage() {
  const params = useParams<{ id: string }>();
  const router = useRouter();
  const engagementId = params.id;

  const [detail, setDetail]   = useState<EngagementDetail | null>(null);
  const [loading, setLoading] = useState(true);
  const [error, setError]     = useState("");
  const [tab, setTab]         = useState<JobTab>("findings");
  const [selectedKey, setSelectedKey] = useState<string | null>(null);
  const [openRun, setOpenRun] = useState<string | null>(null);
  const [logs, setLogs]       = useState<Record<string, LogState>>({});
  const [groupPage, setGroupPage]     = useState(1);
  const [expandedIds, setExpandedIds] = useState<Set<string>>(new Set());

  useEffect(() => {
    let cancelled = false;

    fetch(`/api/engagements/${engagementId}`, { cache: "no-store" })
      .then(async (res) => {
        if (res.status === 401) {
          redirectToLogin();
          return null;
        }
        const payload = (await res.json()) as EngagementDetail & { error?: string };
        if (!res.ok) throw new Error(payload.error ?? "Could not load job");
        return payload;
      })
      .then((payload) => {
        if (cancelled || !payload) return;
        setDetail(payload);
        setError("");
        setGroupPage(1);
        setExpandedIds(new Set());
      })
      .catch((err: unknown) => {
        if (cancelled) return;
        setError(err instanceof Error ? err.message : "Could not load job");
        setDetail(null);
      })
      .finally(() => {
        if (!cancelled) setLoading(false);
      });

    return () => {
      cancelled = true;
    };
  }, [engagementId]);

  const findings = useMemo(
    () =>
      [...(detail?.findings ?? [])].sort(
        (a, b) => (SEV_ORDER[b.severity] ?? 0) - (SEV_ORDER[a.severity] ?? 0)
      ),
    [detail]
  );
  const scans = detail?.scans ?? [];

  const groups = useMemo<FindingGroup[]>(() => {
    const byId = new Map<string, AggregatedFinding[]>();
    for (const finding of findings) {
      const bucket = byId.get(finding.id);
      if (bucket) bucket.push(finding);
      else byId.set(finding.id, [finding]);
    }
    return Array.from(byId.values())
      .map((instances) => ({
        id: instances[0].id,
        title: instances[0].title,
        severity: instances[0].severity,
        instances,
        totalOccurrences: instances.reduce((sum, f) => sum + f.occurrenceCount, 0),
        urlCount: new Set(instances.map((f) => f.url)).size,
      }))
      .sort((a, b) => (SEV_ORDER[b.severity] ?? 0) - (SEV_ORDER[a.severity] ?? 0));
  }, [findings]);

  const totalGroupPages = Math.max(1, Math.ceil(groups.length / FINDINGS_PAGE_SIZE));
  const pageGroups = groups.slice(
    (groupPage - 1) * FINDINGS_PAGE_SIZE,
    groupPage * FINDINGS_PAGE_SIZE
  );

  function toggleGroup(id: string) {
    setExpandedIds((prev) => {
      const next = new Set(prev);
      if (next.has(id)) next.delete(id);
      else next.add(id);
      return next;
    });
  }

  const selectedFinding = useMemo(
    () => findings.find((f) => f.instanceId === selectedKey) ?? findings[0] ?? null,
    [findings, selectedKey]
  );

  const counts = useMemo(() => {
    const c = { critical: 0, high: 0, medium: 0, low: 0, info: 0 } as Record<string, number>;
    for (const f of findings) c[String(f.severity).toLowerCase()] = (c[String(f.severity).toLowerCase()] ?? 0) + 1;
    return c;
  }, [findings]);

  const highestRisk = (["critical", "high", "medium", "low", "info"] as const).find((s) => counts[s] > 0) ?? null;
  const newSinceLastScan = findings.filter((f) => f.comparisonStatus === "new").length;
  const fixedSinceLastScan = findings.filter((f) => f.comparisonStatus === "fixed").length;
  const lastScan = scans[0] ?? null;
  const target = lastScan?.targetUrl ?? detail?.engagement.scopeHosts?.[0] ?? "";
  const host = hostnameOf(target);

  function buildJobReport(): ScanReport | null {
    if (!detail) return null;
    const startedTimes = scans.map((s) => s.startedAt ?? s.createdAt).filter((v): v is string => Boolean(v)).sort();
    const finishedTimes = scans.map((s) => s.finishedAt).filter((v): v is string => Boolean(v)).sort();
    return {
      target: target || host,
      startedAt: startedTimes[0] ?? detail.engagement.createdAt,
      finishedAt: finishedTimes[finishedTimes.length - 1] ?? new Date().toISOString(),
      options: {
        maxPages: scans.reduce((max, s) => Math.max(max, s.maxPages), 0),
        activeChecks: scans.some((s) => s.activeChecks),
        engine: "rulescan",
      },
      // No unified page list across a job's repeat scans — export focuses
      // on the deduplicated findings, not per-page crawl detail.
      pages: [],
      findings,
    };
  }

  function exportFilename(ext: string) {
    return `chaos-${host || "job"}-${Date.now()}.${ext}`;
  }

  function downloadJobJson() {
    const report = buildJobReport();
    if (!report) return;
    const blob = new Blob([JSON.stringify(report, null, 2)], { type: "application/json" });
    downloadBlob(blob, exportFilename("json"));
  }

  function downloadJobMarkdown() {
    const report = buildJobReport();
    if (!report) return;
    const blob = new Blob([renderMarkdownReport(report, null)], { type: "text/markdown" });
    downloadBlob(blob, exportFilename("md"));
  }

  function downloadJobHtml() {
    const report = buildJobReport();
    if (!report) return;
    const blob = new Blob([renderHtmlReport(report, null)], { type: "text/html" });
    downloadBlob(blob, exportFilename("html"));
  }

  function printJobPdf() {
    const report = buildJobReport();
    if (!report) return;
    const win = window.open("", "_blank");
    if (!win) return;
    win.document.write(renderHtmlReport(report, null, { autoPrint: true }));
    win.document.close();
  }

  async function toggleRun(scanId: string) {
    if (openRun === scanId) {
      setOpenRun(null);
      return;
    }
    setOpenRun(scanId);
    if (!logs[scanId]) {
      setLogs((p) => ({ ...p, [scanId]: "loading" }));
      try {
        const res = await fetch(`/api/scans/${scanId}`, { cache: "no-store" });
        const payload = (await res.json()) as { progressLog?: ScanProgressLog[] };
        setLogs((p) => ({ ...p, [scanId]: payload.progressLog ?? [] }));
      } catch {
        setLogs((p) => ({ ...p, [scanId]: "error" }));
      }
    }
  }

  return (
    <main className="appShell">
      <NavRail />

      <section className="workbench">
        <button className="backLink" onClick={() => router.push("/customers")} type="button">
          <ArrowLeft size={15} aria-hidden="true" /> Jobs
        </button>

        {loading && <div className="surface" style={{ marginTop: 12, padding: 18 }}><div className="mutedBlock compact">Loading...</div></div>}
        {!loading && error && <div className="surface" style={{ marginTop: 12, padding: 18 }}><div className="mutedBlock compact">{error}</div></div>}

        {!loading && detail && (
          <>
            {/* Hero */}
            <div className="jobHero surface">
              <div className="jobHeroTop">
                <div className="jobSite">
                  <span className="jobFav"><Globe2 size={20} aria-hidden="true" /></span>
                  <div>
                    <h1>{host || detail.engagement.customerName}</h1>
                    <div className="jobUrl">{target || detail.engagement.engagementName}</div>
                  </div>
                </div>
                <div className="jobHeroActions">
                  <span className="scopeBadge"><CheckCircle2 size={13} aria-hidden="true" /> In scope</span>
                  <div className="jobExportGroup">
                    <button className="iconButton" onClick={downloadJobJson} title="Export JSON" type="button">
                      <Download size={15} aria-hidden="true" />
                    </button>
                    <button className="iconButton" onClick={downloadJobMarkdown} title="Export Markdown" type="button">
                      <FileCode2 size={15} aria-hidden="true" />
                    </button>
                    <button className="iconButton" onClick={downloadJobHtml} title="Export HTML" type="button">
                      <FileText size={15} aria-hidden="true" />
                    </button>
                    <button className="iconButton" onClick={printJobPdf} title="Export PDF" type="button">
                      <Printer size={15} aria-hidden="true" />
                    </button>
                  </div>
                  <button
                    className="ghostButton"
                    type="button"
                    onClick={() => router.push(`/targets?engagementId=${encodeURIComponent(engagementId)}`)}
                    title="Saved targets for this job"
                  >
                    <Crosshair size={15} aria-hidden="true" /> Targets
                  </button>
                  <button
                    className="runButton"
                    type="button"
                    onClick={() => {
                      const params = new URLSearchParams({ target, engagementId });
                      if (detail) {
                        params.set("customerName", detail.engagement.customerName);
                        params.set("engagementName", detail.engagement.engagementName);
                      }
                      router.push(`/?${params.toString()}`);
                    }}
                  >
                    <Play size={15} aria-hidden="true" /> Run new scan
                  </button>
                </div>
              </div>

              <div className="jobStats">
                <div className="jobStat">
                  <span>Distinct bugs</span>
                  <strong>{findings.length} <small>- {detail.engagement.totalFindings} occ.</small></strong>
                </div>
                <div className="jobStat">
                  <span>Scans run</span>
                  <strong>{scans.length}</strong>
                </div>
                <div className="jobStat">
                  <span>Highest risk</span>
                  <strong style={{ color: highestRisk ? `var(--${highestRisk})` : "var(--muted)" }}>
                    {highestRisk ? capitalize(highestRisk) : "Clean"}
                  </strong>
                </div>
                <div className="jobStat">
                  <span>Last scan</span>
                  <strong style={{ fontSize: 15 }}>{lastScan ? relativeTime(lastScan.createdAt) : "-"}</strong>
                </div>
              </div>
            </div>

            {/* Tabs */}
            <div className="jobTabs" role="tablist">
              <button className={`jobTab ${tab === "findings" ? "on" : ""}`} onClick={() => setTab("findings")} type="button">Unique findings</button>
              <button className={`jobTab ${tab === "runs" ? "on" : ""}`} onClick={() => setTab("runs")} type="button">Scan runs</button>
              <button className={`jobTab ${tab === "coverage" ? "on" : ""}`} onClick={() => setTab("coverage")} type="button">Coverage</button>
            </div>

            {tab === "findings" && (
              <div className="workGrid">
                <section className="surface">
                  <div className="surfaceHeader compact">
                    <div>
                      <h2>Unique findings</h2>
                      <span>
                        Deduplicated across all {scans.length} scan(s) of this job
                        {(newSinceLastScan > 0 || fixedSinceLastScan > 0) && (
                          <>
                            {" — "}
                            {newSinceLastScan > 0 && `${newSinceLastScan} new`}
                            {newSinceLastScan > 0 && fixedSinceLastScan > 0 && ", "}
                            {fixedSinceLastScan > 0 && `${fixedSinceLastScan} fixed`}
                            {" since the previous scan"}
                          </>
                        )}
                      </span>
                    </div>
                  </div>

                  <div className="jobFindingHead">
                    <span>Severity</span><span>Finding</span><span>CVSS</span><span>Seen</span><span>Status</span>
                  </div>

                  {pageGroups.map((group) => {
                    const isExpanded = expandedIds.has(group.id);
                    return (
                      <div className="jobFindingGroup" key={group.id}>
                        <button
                          className={`jobFindingRow jobFindingGroupHead ${isExpanded ? "expanded" : ""}`}
                          onClick={() => toggleGroup(group.id)}
                          type="button"
                        >
                          <SeverityBadge severity={group.severity} />
                          <div className="findingName">
                            <span className="jobFindingChevron" aria-hidden="true">
                              {isExpanded ? <ChevronDown size={14} /> : <ChevronRight size={14} />}
                            </span>
                            <strong>{group.title}</strong>
                            <code>{group.urlCount} URL{group.urlCount === 1 ? "" : "s"}</code>
                          </div>
                          <span className={`cvssCell sev-${String(group.severity).toLowerCase()}`}>{cvssLabel(group.severity)}</span>
                          <span className="seenCell">{group.totalOccurrences}x<small> / {scans.length}</small></span>
                          <span className="statusCell">{group.instances.length} instance{group.instances.length === 1 ? "" : "s"}</span>
                        </button>

                        {isExpanded && (
                          <div className="jobFindingChildren">
                            {group.instances.map((finding) => (
                              <button
                                className={`jobFindingRow jobFindingChildRow ${selectedFinding?.instanceId === finding.instanceId ? "selected" : ""}`}
                                key={finding.instanceId}
                                onClick={() => setSelectedKey(finding.instanceId)}
                                type="button"
                              >
                                <SeverityBadge severity={finding.severity} />
                                <div className="findingName">
                                  <code>{finding.url}</code>
                                </div>
                                <span className={`cvssCell sev-${String(finding.severity).toLowerCase()}`}>{cvssLabel(finding.severity)}</span>
                                <span className="seenCell">
                                  {finding.occurrenceCount}x<small> / {scans.length}</small>
                                  {finding.comparisonStatus === "new" && <span className="comparisonBadge new">New</span>}
                                  {finding.comparisonStatus === "fixed" && <span className="comparisonBadge fixed">Fixed</span>}
                                </span>
                                <span className="statusCell">{prettyStatus(finding.workflowStatus)}</span>
                              </button>
                            ))}
                          </div>
                        )}
                      </div>
                    );
                  })}

                  {groups.length === 0 && <div className="mutedBlock">No findings recorded for this job yet.</div>}

                  <Pagination
                    page={groupPage}
                    totalPages={totalGroupPages}
                    total={groups.length}
                    pageSize={FINDINGS_PAGE_SIZE}
                    onChange={setGroupPage}
                  />
                </section>

                <aside className="inspectorStack">
                  <section className="surface">
                    <div className="surfaceHeader compact">
                      <div>
                        <h2>Inspector</h2>
                        <span>{selectedFinding?.id ?? "No finding selected"}</span>
                      </div>
                      <AlertTriangle size={17} aria-hidden="true" />
                    </div>

                    {selectedFinding ? (
                      <JobFindingDetail
                        key={selectedFinding.instanceId}
                        finding={selectedFinding}
                        onUpdated={(updated) =>
                          setDetail((prev) => prev && {
                            ...prev,
                            findings: prev.findings.map((f) => (f.instanceId === updated.instanceId ? { ...f, ...updated } : f)),
                          })
                        }
                      />
                    ) : (
                      <div className="mutedBlock">Select a finding to inspect</div>
                    )}
                  </section>
                </aside>
              </div>
            )}

            {tab === "runs" && (
              <section className="surface">
                <div className="surfaceHeader compact">
                  <div>
                    <h2>Scan runs</h2>
                    <span>Full log of every scan executed against this job</span>
                  </div>
                </div>

                {scans.map((scan, i) => (
                  <div className={`jobRun ${openRun === scan.id ? "open" : ""}`} key={scan.id}>
                    <button className="jobRunHead" onClick={() => void toggleRun(scan.id)} type="button">
                      <svg className="jobRunChevron" width="14" height="14" viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="2.5" strokeLinecap="round" strokeLinejoin="round"><path d="M9 18l6-6-6-6" /></svg>
                      <div className="jobRunWhen">
                        <strong>Run #{scans.length - i} - {engineLabel(scan.scanEngine, scan.activeChecks)}</strong>
                        <small>{formatTime(scan.createdAt)} - {scan.scanEngine === "zap" ? "ZAP" : "Chaos"} engine</small>
                      </div>
                      <SevMini scan={scan} />
                      <span className="jobRunPages">{scan.pagesSeen ?? "-"}/{scan.maxPages} pages</span>
                      <span className={`scanStatusBadge ${scan.status}`}>{scan.status}</span>
                    </button>

                    {openRun === scan.id && (
                      <div className="jobRunLog">
                        <RunLog state={logs[scan.id]} scan={scan} />
                      </div>
                    )}
                  </div>
                ))}

                {scans.length === 0 && <div className="mutedBlock">No scans recorded yet.</div>}
              </section>
            )}

            {tab === "coverage" && (
              <section className="surface" style={{ padding: 18 }}>
                <div className="mutedText" style={{ marginBottom: 14 }}>
                  OWASP Top 10 categories with at least one finding across this job&apos;s scans.
                </div>
                <div className="coverageGrid">
                  {Object.entries(OWASP_LABELS).map(([cat, label]) => {
                    const hit = findings.some((f) => owaspFor(f.id) === cat);
                    return (
                      <div key={cat} className={`coverageCard ${hit ? "hit" : ""}`}>
                        <div className="coverageCat">{cat}</div>
                        <div className="coverageLabel">{label}</div>
                        <div className="coverageState">{hit ? "Issues found" : "Not detected"}</div>
                      </div>
                    );
                  })}
                </div>
              </section>
            )}
          </>
        )}
      </section>
    </main>
  );
}

function SevMini({ scan }: { scan: ScanRunSummary }) {
  const items: [string, number][] = [
    ["critical", scan.criticalCount],
    ["high", scan.highCount],
    ["medium", scan.mediumCount],
    ["low", scan.lowCount],
  ];
  return (
    <div className="sevMini">
      {items.filter(([, n]) => n > 0).map(([sev, n]) => (
        <span key={sev} style={{ color: `var(--${sev})` }}>
          <i style={{ background: `var(--${sev})` }} />{n}
        </span>
      ))}
      {items.every(([, n]) => n === 0) && <span className="mutedText">no bugs</span>}
    </div>
  );
}

function RunLog({ state, scan }: { state: LogState | undefined; scan: ScanRunSummary }) {
  if (state === "loading") return <div className="mutedBlock compact">Loading log...</div>;
  if (state === "error") return <div className="mutedBlock compact">Could not load this scan&apos;s log.</div>;
  const log = Array.isArray(state) ? state : [];

  return (
    <div className="rawBlock">
      <div className="runLogHead">scan log - {scan.targetUrl}</div>
      {log.length === 0 ? (
        <pre>{`started   ${formatTime(scan.startedAt ?? scan.createdAt)}\nengine    ${scan.scanEngine ?? "chaos"} - max ${scan.maxPages} pages\nstatus    ${scan.status} - ${scan.findingCount} findings${scan.finishedAt ? `\nfinished  ${formatTime(scan.finishedAt)}` : ""}`}</pre>
      ) : (
        <pre>{log.map((l) => `${formatClock(l.createdAt)}  ${l.phase.padEnd(9)} ${l.message}`).join("\n")}</pre>
      )}
    </div>
  );
}

function JobFindingDetail({
  finding,
  onUpdated,
}: {
  finding: AggregatedFinding;
  onUpdated: (finding: AggregatedFinding) => void;
}) {
  const [workflowStatus, setWorkflowStatus]     = useState(finding.workflowStatus ?? "new");
  const [assignee, setAssignee]                 = useState(finding.assignee ?? "");
  const [remediationNotes, setRemediationNotes] = useState(finding.remediationNotes ?? "");
  const [retestStatus, setRetestStatus]         = useState(finding.retestStatus ?? "");
  const [saving, setSaving]                     = useState(false);
  const [saveError, setSaveError]               = useState("");

  const owasp = owaspFor(finding.id);
  const cwe = cweFor(finding.id);
  const impact = impactFor(finding.id);

  async function saveWorkflow() {
    setSaving(true);
    setSaveError("");
    try {
      const response = await fetch(`/api/scans/${finding.instanceScanId}/findings/${finding.instanceId}`, {
        method: "PATCH",
        headers: { "content-type": "application/json" },
        body: JSON.stringify({ workflowStatus, assignee, remediationNotes, retestStatus }),
      });
      const payload = (await response.json()) as Record<string, unknown> & { error?: string };
      if (!response.ok) throw new Error((payload.error as string) ?? "Could not update finding");
      onUpdated({ ...finding, workflowStatus, assignee, remediationNotes, retestStatus });
    } catch (err) {
      setSaveError(err instanceof Error ? err.message : "Could not update finding");
    } finally {
      setSaving(false);
    }
  }

  return (
    <div className="findingDetail">
      <div className="detailTags">
        <SeverityBadge severity={finding.severity} />
        <span className={`cvssTag sev-${String(finding.severity).toLowerCase()}`}>CVSS {cvssLabel(finding.severity)}</span>
        {cwe && <span className="taxTag">{cwe}</span>}
        {owasp && <span className="taxTag">OWASP {owasp}</span>}
      </div>
      <h3>{finding.title}</h3>
      {impact && <p className="findingImpact">{impact}</p>}
      <dl>
        <div><dt>URL</dt><dd><code>{finding.url}</code></dd></div>
        <div><dt>Location</dt><dd>{finding.parameter ?? finding.location}</dd></div>
        <div><dt>Occurrences</dt><dd>{finding.occurrenceCount} (first {formatTime(finding.firstSeenAt)}, last {formatTime(finding.lastSeenAt)})</dd></div>
        <div><dt>Evidence</dt><dd>{finding.evidence}</dd></div>
        <div><dt>Remediation</dt><dd>{finding.remediation}</dd></div>
        {(finding.evidenceRequest || finding.evidenceResponse) && (
          <div>
            <dt>Raw evidence</dt>
            <dd>
              {finding.evidenceRequest && (
                <details className="rawEvidenceBlock"><summary>Request</summary><pre>{finding.evidenceRequest}</pre></details>
              )}
              {finding.evidenceResponse && (
                <details className="rawEvidenceBlock"><summary>Response</summary><pre>{finding.evidenceResponse}</pre></details>
              )}
            </dd>
          </div>
        )}
      </dl>
      <div className="workflowEditor">
        <label>
          <span>Status</span>
          <select value={workflowStatus} onChange={(e) => setWorkflowStatus(e.target.value)}>
            <option value="new">New</option>
            <option value="confirmed">Confirmed</option>
            <option value="false_positive">False positive</option>
            <option value="accepted_risk">Accepted risk</option>
            <option value="fixing">Fixing</option>
            <option value="fixed">Fixed</option>
            <option value="retest_passed">Retest passed</option>
            <option value="retest_failed">Retest failed</option>
          </select>
        </label>
        <label>
          <span>Assignee</span>
          <input value={assignee} onChange={(e) => setAssignee(e.target.value)} />
        </label>
        <label>
          <span>Retest</span>
          <input value={retestStatus} onChange={(e) => setRetestStatus(e.target.value)} />
        </label>
        <label className="wide">
          <span>Notes</span>
          <textarea value={remediationNotes} onChange={(e) => setRemediationNotes(e.target.value)} rows={3} />
        </label>
        <button className="saveWorkflowButton" disabled={saving} onClick={() => void saveWorkflow()} type="button">
          {saving ? "Saving" : "Save workflow"}
        </button>
        {saveError && <span className="workflowError">{saveError}</span>}
      </div>
    </div>
  );
}

function SeverityBadge({ severity }: { severity: Severity }) {
  return <span className={`severityBadge ${String(severity).toLowerCase()}`}>{severity}</span>;
}

function hostnameOf(value: string) {
  try { return new URL(value).hostname; } catch { return value; }
}
function capitalize(s: string) { return s.charAt(0).toUpperCase() + s.slice(1); }
function prettyStatus(s?: string) { return (s ?? "new").replace(/_/g, " "); }
function engineLabel(engine?: string, active?: boolean) {
  if (engine === "zap") return "ZAP";
  return active ? "Active" : "Passive";
}
function formatTime(value: string | null) {
  if (!value) return "-";
  const d = new Date(value);
  return Number.isNaN(d.getTime()) ? "-" : d.toLocaleString();
}
function formatClock(value: string) {
  const d = new Date(value);
  return Number.isNaN(d.getTime()) ? "--:--:--" : d.toLocaleTimeString();
}
function relativeTime(value: string) {
  const d = new Date(value).getTime();
  if (Number.isNaN(d)) return "-";
  const diff = Date.now() - d;
  const mins = Math.floor(diff / 60000);
  if (mins < 1) return "just now";
  if (mins < 60) return `${mins}m ago`;
  const hrs = Math.floor(mins / 60);
  if (hrs < 24) return `${hrs}h ago`;
  return `${Math.floor(hrs / 24)}d ago`;
}
function redirectToLogin() {
  const from = `${window.location.pathname}${window.location.search}`;
  window.location.replace(`/login?from=${encodeURIComponent(from)}`);
}
