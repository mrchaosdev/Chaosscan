"use client";

import {
  Activity,
  AlertTriangle,
  CheckCircle2,
  Clock3,
  Database,
  Download,
  FileCode2,
  FileText,
  Globe2,
  KeyRound,
  Loader2,
  Play,
  Search,
  SlidersHorizontal
} from "lucide-react";
import { FormEvent, useCallback, useEffect, useMemo, useState } from "react";
import { NavRail } from "@/components/NavRail";
import { Pagination } from "@/components/Pagination";
import type {
  RuleSet,
  ScanFinding,
  ScanHistoryResponse,
  ScanJobResponse,
  ScanReport,
  ScanRunSummary,
  Severity,
  StoredScanReport
} from "@/lib/types";

type ScanState = "idle" | "running" | "done" | "error";

const FINDINGS_PAGE_SIZE = 25;
type ScanProfile = "passive" | "quick" | "full" | "zap" | "custom";
type ProfileOption = Exclude<ScanProfile, "custom">;
type SeverityFilter = "all" | "critical" | "high" | "medium" | "low" | "info";
type SortMode = "severity" | "title" | "confidence" | "location";
type InspectorTab = "evidence" | "remediation" | "references" | "raw";

const severityOrder: Record<string, number> = {
  critical: 5, high: 4, medium: 3, low: 2, info: 1
};

const scanProfiles: Record<ProfileOption, { label: string; maxPages: number; activeChecks: boolean; engine: string }> = {
  passive: { label: "Passive", maxPages: 20, activeChecks: false, engine: "rulescan" },
  quick:   { label: "Quick",   maxPages: 50, activeChecks: false, engine: "rulescan" },
  full:    { label: "Full",    maxPages: 100, activeChecks: true,  engine: "rulescan" },
  zap:     { label: "ZAP Full", maxPages: 250, activeChecks: true,  engine: "zap" }
};

const defaultReport: ScanReport = {
  target: "", startedAt: "", finishedAt: "",
  options: { maxPages: 10, activeChecks: false, engine: "rulescan" },
  pages: [], findings: []
};

export default function Home() {
  const [target, setTarget]           = useState("");
  const [scanProfile, setScanProfile] = useState<ScanProfile>("quick");
  const [maxPages, setMaxPages]       = useState(20);
  const [activeChecks, setActiveChecks] = useState(false);
  const [scanEngine, setScanEngine]     = useState("rulescan");
  const [authorized, setAuthorized]     = useState(false);
  const [authExpanded, setAuthExpanded] = useState(false);
  const [customHeadersText, setCustomHeadersText] = useState("");
  const [customerName, setCustomerName] = useState("");
  const [engagementName, setEngagementName] = useState("");
  const [authorizedBy, setAuthorizedBy] = useState("");
  const [scopeHostsText, setScopeHostsText] = useState("");
  const [scopeNotes, setScopeNotes] = useState("");
  const [status, setStatus]             = useState<ScanState>("idle");
  const [message, setMessage]         = useState("Ready");
  const [report, setReport]           = useState<ScanReport>(defaultReport);
  const [currentScan, setCurrentScan] = useState<StoredScanReport | null>(null);
  const [rules, setRules]             = useState<RuleSet | null>(null);
  const [historyEnabled, setHistoryEnabled] = useState(false);
  const [history, setHistory]         = useState<ScanRunSummary[]>([]);
  const [selectedFindingKey, setSelectedFindingKey] = useState<string | null>(null);
  const [severityFilter, setSeverityFilter] = useState<SeverityFilter>("all");
  const [query, setQuery]             = useState("");
  const [sortMode, setSortMode]       = useState<SortMode>("severity");
  const [inspectorTab, setInspectorTab] = useState<InspectorTab>("evidence");
  const [findingsPage, setFindingsPage] = useState(1);

  const loadHistory = useCallback(async () => {
    try {
      const res = await fetch("/api/scans", { cache: "no-store" });
      const payload = (await res.json()) as ScanHistoryResponse;
      setHistoryEnabled(payload.enabled);
      setHistory(payload.scans);
    } catch {
      setHistoryEnabled(false);
      setHistory([]);
    }
  }, []);

  useEffect(() => {
    let mounted = true;

    fetch("/api/rules")
      .then((r) => r.json())
      .then((p: RuleSet) => { if (mounted) setRules(p); })
      .catch(() => { if (mounted) setRules(null); });

    fetch("/api/scans", { cache: "no-store" })
      .then((r) => r.json())
      .then((p: ScanHistoryResponse) => {
        if (!mounted) return;
        setHistoryEnabled(p.enabled);
        setHistory(p.scans);
      })
      .catch(() => {
        if (!mounted) return;
        setHistoryEnabled(false);
        setHistory([]);
      });

    // Load scan report when navigating from history page (?scan=<id>)
    const scanId = new URLSearchParams(window.location.search).get("scan");
    if (scanId) void loadStoredScan(scanId);

    return () => { mounted = false; };
  }, []);

  const visibleFindings = useMemo(() => {
    const q = query.trim().toLowerCase();
    return [...report.findings]
      .filter((f) => {
        if (severityFilter !== "all" && f.severity.toLowerCase() !== severityFilter) return false;
        if (!q) return true;
        return [f.id, f.title, f.url, f.parameter ?? "", f.location, f.evidence, f.remediation]
          .join(" ").toLowerCase().includes(q);
      })
      .sort((a, b) => compareFindings(a, b, sortMode));
  }, [query, report.findings, severityFilter, sortMode]);

  const findingsTotalPages = Math.max(1, Math.ceil(visibleFindings.length / FINDINGS_PAGE_SIZE));
  const findingsPageItems  = visibleFindings.slice(
    (findingsPage - 1) * FINDINGS_PAGE_SIZE,
    findingsPage * FINDINGS_PAGE_SIZE
  );

  const severityCounts = useMemo(() => countBySeverity(report.findings), [report.findings]);
  const selectedFinding = useMemo(
    () => visibleFindings.find((f, i) => findingKey(f, i) === selectedFindingKey) ?? visibleFindings[0] ?? null,
    [selectedFindingKey, visibleFindings]
  );

  const activeRuleCount     = rules?.rules.filter((r) => r.enabled !== false).length ?? 0;
  const passiveRuleCount    = rules?.rules.filter((r) => r.mode === "passive").length ?? 0;
  const activeRuleModeCount = rules?.rules.filter((r) => r.mode === "active").length ?? 0;

  function applyProfile(profile: ProfileOption) {
    setScanProfile(profile);
    setMaxPages(scanProfiles[profile].maxPages);
    setActiveChecks(scanProfiles[profile].activeChecks);
    setScanEngine(scanProfiles[profile].engine);
  }

  async function submitScan(event: FormEvent<HTMLFormElement>) {
    event.preventDefault();

    if (activeChecks && !authorized) {
      setStatus("error");
      setMessage("Active/full scan requires authorized scope confirmation");
      return;
    }

    setStatus("running");
    setMessage("Scanning");
    setReport(defaultReport);
    setCurrentScan(null);
    setSelectedFindingKey(null);
    setFindingsPage(1);

    try {
      const res = await fetch("/api/scan-jobs", {
        method: "POST",
        headers: { "content-type": "application/json" },
        body: JSON.stringify({
          target,
          maxPages,
          activeChecks,
          engine: scanEngine,
          authorized,
          customerName,
          engagementName,
          authorizedBy,
          scopeHosts: parseScopeHosts(scopeHostsText),
          scopeNotes,
          customHeaders: parseCustomHeaders(customHeadersText)
        })
      });
      const payload = (await res.json()) as ScanJobResponse & { error?: string };
      if (!res.ok) throw new Error(payload.error ?? "Scan failed");

      setMessage(`Queued ${payload.scanId.slice(0, 8)}`);

      for (let attempt = 0; attempt < 3600; attempt++) {
        const scanRes = await fetch(`/api/scans/${payload.scanId}`, { cache: "no-store" });
        const stored  = (await scanRes.json()) as StoredScanReport & { error?: string };
        if (!scanRes.ok) throw new Error(stored.error ?? "Could not load scan report");

        setCurrentScan(stored);
        setReport(storedToReport(stored));

        if (stored.status === "completed") {
          setStatus("done");
          setMessage("Complete");
          void loadHistory();
          return;
        }
        if (stored.status === "failed") throw new Error(stored.errorMessage ?? "Scan failed");

        setMessage(formatScanMessage(stored));
        await new Promise((resolve) => setTimeout(resolve, 1000));
      }

      throw new Error("Scan is still running. Open it from History.");
    } catch (error) {
      setStatus("error");
      setMessage(error instanceof Error ? error.message : "Scan failed");
    }
  }

  async function loadStoredScan(scanId: string) {
    setStatus("running");
    setMessage("Loading report");
    setSelectedFindingKey(null);

    try {
      const res     = await fetch(`/api/scans/${scanId}`, { cache: "no-store" });
      const payload = (await res.json()) as StoredScanReport & { error?: string };
      if (!res.ok) throw new Error(payload.error ?? "Could not load scan report");

      setCurrentScan(payload);
      setReport(storedToReport(payload));
      setTarget(payload.targetUrl);
      setScanEngine(payload.scanEngine ?? payload.options.engine ?? "rulescan");
      setStatus(payload.status === "failed" ? "error" : payload.status === "completed" ? "done" : "running");
      setMessage(payload.status === "failed" ? (payload.errorMessage ?? "Scan failed") : "Loaded");
    } catch (error) {
      setStatus("error");
      setMessage(error instanceof Error ? error.message : "Could not load scan report");
    }
  }

  function downloadJsonReport() {
    if (!report.finishedAt) return;
    const blob = new Blob([JSON.stringify(report, null, 2)], { type: "application/json" });
    downloadBlob(blob, `rulescan-${Date.now()}.json`);
  }

  function downloadHtmlReport() {
    if (!report.finishedAt) return;
    const blob = new Blob([renderHtmlReport(report)], { type: "text/html" });
    downloadBlob(blob, `rulescan-${Date.now()}.html`);
  }

  function downloadMarkdownReport() {
    if (!report.finishedAt) return;
    const blob = new Blob([renderMarkdownReport(report)], { type: "text/markdown" });
    downloadBlob(blob, `rulescan-${Date.now()}.md`);
  }

  function replaceFinding(updated: ScanFinding) {
    setReport((previous) => ({
      ...previous,
      findings: previous.findings.map((finding) =>
        finding.instanceId === updated.instanceId ? { ...finding, ...updated } : finding
      )
    }));
    setCurrentScan((previous) => previous ? {
      ...previous,
      findings: previous.findings.map((finding) =>
        finding.instanceId === updated.instanceId ? { ...finding, ...updated } : finding
      )
    } : previous);
  }

  const progressPercent = currentScan?.progressPercent ?? (status === "done" ? 100 : status === "running" ? 1 : 0);
  const progressPhase = currentScan?.progressPhase ?? status;
  const progressEta = estimateEta(currentScan);

  const railBottom = (
    <>
      <div className="railFooter">
        {historyEnabled && (
          <div className="railBadge">
            <span className="railBadgeLabel">History</span>
            <span className="railBadgeValue">{history.length} scans</span>
          </div>
        )}
        {rules && (
          <div className="railBadge">
            <span className="railBadgeLabel">Rules</span>
            <span className="railBadgeValue">{activeRuleCount} active</span>
          </div>
        )}
      </div>
      <div className="railStatus">
        <span className={`stateDot ${status}`} />
        <div>
          <strong>{message}</strong>
          <span>{historyEnabled ? "PostgreSQL" : "Memory"}</span>
        </div>
      </div>
    </>
  );

  return (
    <main className="appShell">
      <NavRail bottom={railBottom} />

      <section className="workbench">
        <header className="commandBar">
          <div className="pageTitle">
            <h1>Security Assessment</h1>
            <span>{report.target || "No active report"}</span>
          </div>

          <form className="scanCommand" onSubmit={submitScan}>
            <div className="profileSwitch" aria-label="Scan profile">
              {(Object.keys(scanProfiles) as ProfileOption[]).map((profile) => (
                <button
                  className={scanProfile === profile ? "active" : ""}
                  key={profile}
                  onClick={() => applyProfile(profile)}
                  type="button"
                >
                  {scanProfiles[profile].label}
                </button>
              ))}
              {scanProfile === "custom" && <span>Custom</span>}
            </div>

            <label className="urlField">
              <Globe2 size={17} aria-hidden="true" />
              <input
                type="url"
                value={target}
                onChange={(e) => setTarget(e.target.value)}
                placeholder="https://staging.example.com"
                required
              />
            </label>

            <label className="numberField">
              <span>Pages</span>
              <input
                type="number"
                min={1}
                max={500}
                value={maxPages}
                onChange={(e) => { setMaxPages(Number(e.target.value)); setScanProfile("custom"); }}
              />
            </label>

            <label className="engineField">
              <span>Engine</span>
              <select
                value={scanEngine}
                onChange={(e) => { setScanEngine(e.target.value); setScanProfile("custom"); }}
              >
                <option value="rulescan">RuleScan</option>
                <option value="zap">ZAP</option>
              </select>
            </label>

            <label className="checkField">
              <input
                type="checkbox"
                checked={activeChecks}
                onChange={(e) => { setActiveChecks(e.target.checked); setScanProfile("custom"); }}
              />
              <span>Active</span>
            </label>

            <label className="checkField">
              <input
                type="checkbox"
                checked={authorized}
                onChange={(e) => setAuthorized(e.target.checked)}
              />
              <span>Authorized</span>
            </label>

            <button
              type="button"
              className={`authToggle ${authExpanded ? "active" : ""}`}
              onClick={() => setAuthExpanded((v) => !v)}
              title="Custom authentication headers"
            >
              <KeyRound size={14} aria-hidden="true" />
              Auth
            </button>

            <button className="runButton" disabled={status === "running"} type="submit">
              {status === "running"
                ? <Loader2 size={17} className="spin" aria-hidden="true" />
                : <Play size={17} aria-hidden="true" />}
              Run
            </button>

            {authExpanded && (
              <div className="authPanel">
                <div className="authPanelLabel">
                  <KeyRound size={13} aria-hidden="true" />
                  <span>Authentication Headers</span>
                </div>
                <textarea
                  className="authHeadersInput"
                  value={customHeadersText}
                  onChange={(e) => setCustomHeadersText(e.target.value)}
                  placeholder={"Cookie: session=abc123; csrf=xyz\nAuthorization: Bearer eyJhbGciOiJIUzI1NiJ9..."}
                  rows={3}
                  spellCheck={false}
                  autoComplete="off"
                />
                <p className="authHint">
                  One header per line · <code>Name: value</code> format ·
                  Sent with every request in the scan session
                </p>
              </div>
            )}

            <div className="engagementPanel">
              <label>
                <span>Customer</span>
                <input
                  value={customerName}
                  onChange={(e) => setCustomerName(e.target.value)}
                  placeholder="Acme Corp"
                />
              </label>
              <label>
                <span>Engagement</span>
                <input
                  value={engagementName}
                  onChange={(e) => setEngagementName(e.target.value)}
                  placeholder="External web assessment"
                />
              </label>
              <label>
                <span>Authorized By</span>
                <input
                  value={authorizedBy}
                  onChange={(e) => setAuthorizedBy(e.target.value)}
                  placeholder="name / ticket / email"
                />
              </label>
              <label>
                <span>Scope Hosts</span>
                <input
                  value={scopeHostsText}
                  onChange={(e) => setScopeHostsText(e.target.value)}
                  placeholder="example.com, *.example.com"
                />
              </label>
              <label className="wide">
                <span>Scope Notes</span>
                <input
                  value={scopeNotes}
                  onChange={(e) => setScopeNotes(e.target.value)}
                  placeholder="contract, ticket, time window, exclusions"
                />
              </label>
            </div>
          </form>
        </header>

        {(status === "running" || currentScan) && (
          <section className="progressBand" aria-label="Scan progress">
            <div>
              <strong>{progressPercent}%</strong>
              <span>{currentScan?.progressMessage ?? progressPhase}</span>
            </div>
            <div className="progressMeta">
              <span>{progressPhase}</span>
              <span>{progressEta}</span>
              <span>{currentScan?.scanEngine ?? scanEngine}</span>
            </div>
            <div className="progressTrack">
              <span style={{ width: `${Math.min(100, Math.max(0, progressPercent))}%` }} />
            </div>
          </section>
        )}

        <section className="metricStrip" aria-label="Finding totals">
          <Metric title="Critical" value={severityCounts.critical} severity="critical" />
          <Metric title="High"     value={severityCounts.high}     severity="high" />
          <Metric title="Medium"   value={severityCounts.medium}   severity="medium" />
          <Metric title="Low"      value={severityCounts.low}      severity="low" />
          <Metric title="Rules"    value={activeRuleCount}         severity="info" />
        </section>

        <section className="workGrid">
          <section className="surface resultsSurface">
            <div className="surfaceHeader">
              <div>
                <h2>Findings</h2>
                <span>
                {visibleFindings.length} of {report.findings.length} findings
                {findingsTotalPages > 1 && ` · page ${findingsPage}/${findingsTotalPages}`}
              </span>
              </div>
              <div className="headerActions">
                <button className="iconButton" onClick={downloadMarkdownReport} disabled={!report.finishedAt} title="Download Markdown">
                  <FileCode2 size={17} aria-hidden="true" />
                </button>
                <button className="iconButton" onClick={downloadHtmlReport} disabled={!report.finishedAt} title="Download HTML">
                  <FileText size={17} aria-hidden="true" />
                </button>
                <button className="iconButton" onClick={downloadJsonReport} disabled={!report.finishedAt} title="Download JSON">
                  <Download size={17} aria-hidden="true" />
                </button>
              </div>
            </div>

            <div className="findingsToolbar">
              <label className="searchBox">
                <Search size={16} aria-hidden="true" />
                <input
                  type="search"
                  value={query}
                  onChange={(e) => { setQuery(e.target.value); setFindingsPage(1); }}
                  placeholder="Search findings, URLs, evidence"
                />
              </label>
              <select
                aria-label="Filter severity"
                value={severityFilter}
                onChange={(e) => { setSeverityFilter(e.target.value as SeverityFilter); setFindingsPage(1); }}
              >
                <option value="all">All severities</option>
                <option value="critical">Critical</option>
                <option value="high">High</option>
                <option value="medium">Medium</option>
                <option value="low">Low</option>
                <option value="info">Info</option>
              </select>
              <select
                aria-label="Sort findings"
                value={sortMode}
                onChange={(e) => { setSortMode(e.target.value as SortMode); setFindingsPage(1); }}
              >
                <option value="severity">Sort: Severity</option>
                <option value="title">Sort: Title</option>
                <option value="confidence">Sort: Confidence</option>
                <option value="location">Sort: Location</option>
              </select>
            </div>

            <div className="findingsTable">
              <div className="tableHead">
                <span>Severity</span>
                <span>Finding</span>
                <span>Confidence</span>
                <span>Location</span>
              </div>

              {findingsPageItems.map((finding, index) => {
                const index_ = (findingsPage - 1) * FINDINGS_PAGE_SIZE + index;
                const key = findingKey(finding, index_);
                return (
                  <button
                    className={`findingRecord ${selectedFinding === finding ? "selected" : ""}`}
                    key={key}
                    onClick={() => setSelectedFindingKey(key)}
                    type="button"
                  >
                    <SeverityBadge severity={finding.severity} />
                    <div className="findingName">
                      <strong>{finding.title}</strong>
                      <code>{finding.url}</code>
                    </div>
                    <span className="confidence">{finding.confidence}</span>
                    <span className="location">{finding.parameter ?? finding.location}</span>
                  </button>
                );
              })}

              {visibleFindings.length === 0 && (
                <EmptyState status={status} hasReport={report.findings.length > 0} />
              )}

              <Pagination
                page={findingsPage}
                totalPages={findingsTotalPages}
                total={visibleFindings.length}
                pageSize={FINDINGS_PAGE_SIZE}
                onChange={setFindingsPage}
              />
            </div>
          </section>

          <aside className="inspectorStack">
            <section className="surface inspectorSurface">
              <div className="surfaceHeader compact">
                <div>
                  <h2>Inspector</h2>
                  <span>{selectedFinding?.id ?? "No finding selected"}</span>
                </div>
                <AlertTriangle size={17} aria-hidden="true" />
              </div>

              {selectedFinding ? (
                <div className="findingDetail">
                  <SeverityBadge severity={selectedFinding.severity} />
                  <h3>{selectedFinding.title}</h3>
                  <div className="tabs">
                    {(["evidence", "remediation", "references", "raw"] as InspectorTab[]).map((tab) => (
                      <button
                        className={inspectorTab === tab ? "active" : ""}
                        key={tab}
                        onClick={() => setInspectorTab(tab)}
                        type="button"
                      >
                        {tab}
                      </button>
                    ))}
                  </div>
                  <InspectorContent
                    finding={selectedFinding}
                    key={selectedFinding.instanceId ?? selectedFindingKey ?? selectedFinding.id}
                    onFindingUpdated={replaceFinding}
                    scanId={report.scanId}
                    tab={inspectorTab}
                  />
                </div>
              ) : (
                <div className="mutedBlock">Select a finding to inspect</div>
              )}
            </section>

            <section className="surface historySurface">
              <div className="surfaceHeader compact">
                <div>
                  <h2>Recent Scans</h2>
                  <span>{historyEnabled ? `${history.length} saved` : "Unavailable"}</span>
                </div>
              </div>

              <div className="historyList">
                {history.slice(0, 5).map((scan) => (
                  <button
                    className="historyRecord"
                    key={scan.id}
                    onClick={() => void loadStoredScan(scan.id)}
                    type="button"
                  >
                    <div>
                      <strong>{scan.targetUrl}</strong>
                      <span>
                        {scan.status} · {durationBetween(scan.startedAt, scan.finishedAt)} · {formatTime(scan.finishedAt ?? scan.createdAt)}
                      </span>
                    </div>
                    <div className="historyCounts">
                      <span className="highCount">{scan.criticalCount + scan.highCount}</span>
                      <span className="mediumCount">{scan.mediumCount}</span>
                      <span className="lowCount">{scan.lowCount}</span>
                    </div>
                  </button>
                ))}
                {historyEnabled && history.length === 0 && <div className="mutedBlock">No saved scans</div>}
                {!historyEnabled && <div className="mutedBlock">Persistence offline</div>}
              </div>
            </section>

            <section className="surface contextSurface">
              <div className="contextGrid">
                <ContextStat icon={<FileCode2 size={16} />}         label="Pages"    value={report.pages.length.toString()} />
                <ContextStat icon={<Database size={16} />}          label="Findings"  value={report.findings.length.toString()} />
                <ContextStat icon={<SlidersHorizontal size={16} />} label="Passive"  value={passiveRuleCount.toString()} />
                <ContextStat icon={<Activity size={16} />}          label="Active"   value={activeRuleModeCount.toString()} />
              </div>
              <div className="crawlList">
                {report.pages.slice(0, 4).map((page) => (
                  <div className="crawlRecord" key={page.url}>
                    <span className={`statusCode ${page.status >= 400 || page.status === 0 ? "bad" : "ok"}`}>
                      {page.status || "ERR"}
                    </span>
                    <div>
                      <strong>{page.title || "Untitled"}</strong>
                      <code>{page.url}</code>
                    </div>
                  </div>
                ))}
                {report.pages.length === 0 && <div className="mutedBlock">No crawl data</div>}
              </div>
            </section>
          </aside>
        </section>
      </section>
    </main>
  );
}

/* ─── Helper functions ─── */

function parseCustomHeaders(text: string): Record<string, string> {
  const headers: Record<string, string> = {};
  for (const line of text.split("\n")) {
    const idx = line.indexOf(":");
    if (idx > 0) {
      const name  = line.slice(0, idx).trim();
      const value = line.slice(idx + 1).trim();
      if (name && value) headers[name] = value;
    }
  }
  return headers;
}

function parseScopeHosts(text: string): string[] {
  return text
    .split(/[,\n]/)
    .map((value) => value.trim())
    .filter(Boolean);
}

function storedToReport(payload: StoredScanReport): ScanReport {
  return {
    scanId: payload.id,
    target: payload.targetUrl,
    startedAt: payload.startedAt ?? payload.queuedAt ?? payload.createdAt,
    finishedAt: payload.status === "completed" ? (payload.finishedAt ?? payload.updatedAt ?? payload.createdAt) : "",
    options: payload.options,
    pages: payload.pages ?? [],
    findings: payload.findings ?? []
  };
}

function formatScanMessage(scan: StoredScanReport) {
  const percent = scan.progressPercent ?? 0;
  const phase = scan.progressPhase ?? scan.status;
  return `${percent}% ${phase}`;
}

function estimateEta(scan: StoredScanReport | null) {
  if (!scan || scan.status !== "running" || !scan.startedAt || !scan.progressPercent || scan.progressPercent <= 0) {
    return "ETA pending";
  }
  const started = new Date(scan.startedAt).getTime();
  if (Number.isNaN(started)) return "ETA pending";
  const elapsedSeconds = Math.max(1, Math.round((Date.now() - started) / 1000));
  const totalSeconds = Math.round(elapsedSeconds / (scan.progressPercent / 100));
  const remaining = Math.max(0, totalSeconds - elapsedSeconds);
  if (remaining < 60) return `ETA ${remaining}s`;
  return `ETA ${Math.floor(remaining / 60)}m ${remaining % 60}s`;
}

function countBySeverity(findings: ScanFinding[]) {
  return findings.reduce(
    (acc, f) => {
      const key = f.severity.toLowerCase();
      if (key in acc) acc[key as keyof typeof acc] += 1;
      return acc;
    },
    { critical: 0, high: 0, medium: 0, low: 0 }
  );
}

function findingKey(finding: ScanFinding, index: number) {
  return `${finding.id}-${finding.url}-${finding.parameter ?? "none"}-${index}`;
}

function compareFindings(a: ScanFinding, b: ScanFinding, sortMode: SortMode) {
  if (sortMode === "severity")   return (severityOrder[b.severity] ?? 0) - (severityOrder[a.severity] ?? 0);
  if (sortMode === "confidence") return b.confidence.localeCompare(a.confidence);
  if (sortMode === "location")   return (a.parameter ?? a.location).localeCompare(b.parameter ?? b.location);
  return a.title.localeCompare(b.title);
}

function downloadBlob(blob: Blob, filename: string) {
  const url    = URL.createObjectURL(blob);
  const anchor = document.createElement("a");
  anchor.href  = url;
  anchor.download = filename;
  anchor.click();
  URL.revokeObjectURL(url);
}

/* ─── Sub-components ─── */

function Metric({ title, value, severity }: { title: string; value: number; severity: Severity }) {
  return (
    <div className={`metricCard ${severity}`}>
      <span>{title}</span>
      <strong>{value}</strong>
    </div>
  );
}

function ContextStat({ icon, label, value }: { icon: React.ReactNode; label: string; value: string }) {
  return (
    <div className="contextStat">
      <span>{icon}</span>
      <div>
        <strong>{value}</strong>
        <em>{label}</em>
      </div>
    </div>
  );
}

export function SeverityBadge({ severity }: { severity: Severity }) {
  return <span className={`severityBadge ${severity.toLowerCase()}`}>{severity}</span>;
}

function formatTime(value: string) {
  const date = new Date(value);
  if (Number.isNaN(date.getTime())) return "—";
  return date.toLocaleString();
}

function durationBetween(start: string | null, end: string | null) {
  if (!start || !end) return "—";
  const started  = new Date(start).getTime();
  const finished = new Date(end).getTime();
  if (Number.isNaN(started) || Number.isNaN(finished)) return "—";
  const seconds = Math.max(0, Math.round((finished - started) / 1000));
  if (seconds < 60) return `${seconds}s`;
  return `${Math.floor(seconds / 60)}m ${seconds % 60}s`;
}

function InspectorContent({
  finding,
  onFindingUpdated,
  scanId,
  tab
}: {
  finding: ScanFinding;
  onFindingUpdated: (finding: ScanFinding) => void;
  scanId?: string;
  tab: InspectorTab;
}) {
  const [workflowStatus, setWorkflowStatus] = useState(finding.workflowStatus ?? "new");
  const [assignee, setAssignee] = useState(finding.assignee ?? "");
  const [remediationNotes, setRemediationNotes] = useState(finding.remediationNotes ?? "");
  const [retestStatus, setRetestStatus] = useState(finding.retestStatus ?? "");
  const [saving, setSaving] = useState(false);
  const [workflowError, setWorkflowError] = useState("");

  async function saveWorkflow() {
    if (!scanId || !finding.instanceId) return;
    setSaving(true);
    setWorkflowError("");
    try {
      const response = await fetch(`/api/scans/${scanId}/findings/${finding.instanceId}`, {
        method: "PATCH",
        headers: { "content-type": "application/json" },
        body: JSON.stringify({
          workflowStatus,
          assignee,
          remediationNotes,
          retestStatus
        })
      });
      const payload = (await response.json()) as ScanFinding & { error?: string };
      if (!response.ok) throw new Error(payload.error ?? "Could not update finding");
      onFindingUpdated(payload);
    } catch (error) {
      setWorkflowError(error instanceof Error ? error.message : "Could not update finding");
    } finally {
      setSaving(false);
    }
  }

  if (tab === "remediation") {
    return (
      <div className="remediationStack">
        <dl>
          <div><dt>Remediation</dt><dd>{finding.remediation}</dd></div>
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
            <textarea
              value={remediationNotes}
              onChange={(e) => setRemediationNotes(e.target.value)}
              rows={3}
            />
          </label>
          <button
            className="saveWorkflowButton"
            disabled={saving || !scanId || !finding.instanceId}
            onClick={() => void saveWorkflow()}
            type="button"
          >
            {saving ? "Saving" : "Save Workflow"}
          </button>
          {workflowError && <span className="workflowError">{workflowError}</span>}
        </div>
      </div>
    );
  }
  if (tab === "references") {
    return finding.references.length > 0 ? (
      <ul className="referenceList">
        {finding.references.map((ref) => (
          <li key={ref}><a href={ref} rel="noreferrer" target="_blank">{ref}</a></li>
        ))}
      </ul>
    ) : (
      <div className="mutedBlock compact">No references for this rule</div>
    );
  }
  if (tab === "raw") {
    return <pre className="rawBlock">{JSON.stringify(finding, null, 2)}</pre>;
  }
  return (
    <dl>
      <div><dt>URL</dt><dd><code>{finding.url}</code></dd></div>
      <div><dt>Location</dt><dd>{finding.parameter ?? finding.location}</dd></div>
      <div><dt>Evidence</dt><dd>{finding.evidence}</dd></div>
    </dl>
  );
}

function EmptyState({ status, hasReport }: { status: ScanState; hasReport: boolean }) {
  if (status === "running") {
    return (
      <div className="emptyState">
        <Loader2 size={21} className="spin" aria-hidden="true" />
        <span>Scanning…</span>
      </div>
    );
  }
  if (status === "done") {
    return (
      <div className="emptyState success">
        <CheckCircle2 size={21} aria-hidden="true" />
        <span>{hasReport ? "No matching findings" : "No findings"}</span>
      </div>
    );
  }
  return (
    <div className="emptyState">
      <Clock3 size={21} aria-hidden="true" />
      <span>No report — enter a target and run a scan</span>
    </div>
  );
}

function renderHtmlReport(report: ScanReport) {
  const rows = report.findings.map((f) => `
    <tr>
      <td>${escapeHtml(f.severity)}</td>
      <td>${escapeHtml(f.title)}</td>
      <td>${escapeHtml(f.confidence)}</td>
      <td>${escapeHtml(f.url)}</td>
      <td>${escapeHtml(f.evidence)}</td>
      <td>${escapeHtml(f.remediation)}</td>
    </tr>`).join("");

  return `<!doctype html>
<html>
  <head>
    <meta charset="utf-8">
    <title>RuleScan Report</title>
    <style>
      body { font-family: Arial, sans-serif; margin: 32px; color: #17202a; }
      table { width: 100%; border-collapse: collapse; margin-top: 24px; }
      th, td { border: 1px solid #d9e0ea; padding: 8px; vertical-align: top; }
      th { background: #f4f6f8; }
    </style>
  </head>
  <body>
    <h1>RuleScan Report</h1>
    <p><strong>Target:</strong> ${escapeHtml(report.target)}</p>
    <p><strong>Finished:</strong> ${escapeHtml(report.finishedAt)}</p>
    <p><strong>Findings:</strong> ${report.findings.length}</p>
    <table>
      <thead>
        <tr><th>Severity</th><th>Finding</th><th>Confidence</th><th>URL</th><th>Evidence</th><th>Remediation</th></tr>
      </thead>
      <tbody>${rows}</tbody>
    </table>
  </body>
</html>`;
}

function renderMarkdownReport(report: ScanReport) {
  const lines = [
    "# RuleScan Security Assessment Report",
    "",
    `**Target:** \`${report.target}\``,
    `**Engine:** \`${report.options.engine ?? "rulescan"}\``,
    `**Started:** ${report.startedAt || "n/a"}`,
    `**Finished:** ${report.finishedAt || "n/a"}`,
    `**Pages:** ${report.pages.length}`,
    `**Findings:** ${report.findings.length}`,
    "",
    "## Findings",
    ""
  ];

  if (report.findings.length === 0) {
    lines.push("No findings were recorded.");
    return lines.join("\n");
  }

  report.findings.forEach((finding, index) => {
    lines.push(`### ${index + 1}. ${finding.title} [${finding.severity.toUpperCase()}]`);
    lines.push("");
    lines.push(`- **Workflow:** \`${finding.workflowStatus ?? "new"}\``);
    lines.push(`- **Confidence:** ${finding.confidence}`);
    lines.push(`- **URL:** \`${finding.url}\``);
    lines.push(`- **Location:** ${finding.parameter ?? finding.location}`);
    lines.push(`- **Evidence:** ${finding.evidence}`);
    lines.push(`- **Remediation:** ${finding.remediation}`);
    if (finding.remediationNotes) lines.push(`- **Notes:** ${finding.remediationNotes}`);
    if (finding.references.length > 0) {
      lines.push("- **References:**");
      finding.references.forEach((ref) => lines.push(`  - ${ref}`));
    }
    lines.push("");
  });

  return lines.join("\n");
}

function escapeHtml(value: string) {
  return value
    .replaceAll("&", "&amp;").replaceAll("<", "&lt;").replaceAll(">", "&gt;")
    .replaceAll('"', "&quot;").replaceAll("'", "&#039;");
}
