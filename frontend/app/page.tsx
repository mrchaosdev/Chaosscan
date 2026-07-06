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
  Printer,
  Search,
  ShieldCheck,
  SlidersHorizontal,
  Square
} from "lucide-react";
import { FormEvent, useCallback, useEffect, useMemo, useState } from "react";
import { NavRail } from "@/components/NavRail";
import { Pagination } from "@/components/Pagination";
import { cvssLabel, cweFor, owaspFor } from "@/lib/taxonomy";
import type {
  EngagementSummary,
  RuleSet,
  ScanFinding,
  ScanHistoryResponse,
  ScanJobResponse,
  ScanReport,
  ScanRunSummary,
  Severity,
  StoredScanReport
} from "@/lib/types";

type ScanState = "idle" | "running" | "canceling" | "canceled" | "done" | "error";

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
  passive: { label: "Passive",  maxPages: 20,  activeChecks: false, engine: "rulescan" },
  quick:   { label: "Standard", maxPages: 50,  activeChecks: false, engine: "rulescan" },
  full:    { label: "Active",   maxPages: 25,  activeChecks: true,  engine: "rulescan" },
  zap:     { label: "ZAP",      maxPages: 150, activeChecks: true,  engine: "zap" }
};

const defaultReport: ScanReport = {
  target: "", startedAt: "", finishedAt: "",
  options: { maxPages: 10, activeChecks: false, engine: "rulescan" },
  pages: [], findings: []
};

export default function Home() {
  const [target, setTarget]           = useState(() =>
    typeof window === "undefined"
      ? ""
      : new URLSearchParams(window.location.search).get("target") ?? ""
  );
  const [scanProfile, setScanProfile] = useState<ScanProfile>("quick");
  const [maxPages, setMaxPages]       = useState(scanProfiles.quick.maxPages);
  const [activeChecks, setActiveChecks] = useState(false);
  const [scanEngine, setScanEngine]     = useState("rulescan");
  const [authorized, setAuthorized]     = useState(false);
  const [authExpanded, setAuthExpanded] = useState(false);
  const [customHeadersText, setCustomHeadersText] = useState("");
  const [loginFlowEnabled, setLoginFlowEnabled] = useState(false);
  const [loginUrl, setLoginUrl] = useState("");
  const [loginMethod, setLoginMethod] = useState<"POST" | "GET">("POST");
  const [loginUsernameField, setLoginUsernameField] = useState("username");
  const [loginPasswordField, setLoginPasswordField] = useState("password");
  const [loginUsername, setLoginUsername] = useState("");
  const [loginPassword, setLoginPassword] = useState("");
  const [loginSuccessUrl, setLoginSuccessUrl] = useState("");
  const [loginSuccessText, setLoginSuccessText] = useState("");
  const [loginFailureText, setLoginFailureText] = useState("");
  const [loginExtraFieldsText, setLoginExtraFieldsText] = useState("");
  const [secondAccountEnabled, setSecondAccountEnabled] = useState(false);
  const [secondUsername, setSecondUsername] = useState("");
  const [secondPassword, setSecondPassword] = useState("");
  const [customerName, setCustomerName] = useState(() =>
    typeof window === "undefined"
      ? ""
      : new URLSearchParams(window.location.search).get("customerName") ?? ""
  );
  const [engagementName, setEngagementName] = useState(() =>
    typeof window === "undefined"
      ? ""
      : new URLSearchParams(window.location.search).get("engagementName") ?? ""
  );
  const [authorizedBy, setAuthorizedBy] = useState("");
  const [scopeHostsText, setScopeHostsText] = useState("");
  const [scopeNotes, setScopeNotes] = useState("");
  const [engagementId, setEngagementId] = useState(() =>
    typeof window === "undefined"
      ? ""
      : new URLSearchParams(window.location.search).get("engagementId") ?? ""
  );
  const [existingEngagements, setExistingEngagements] = useState<EngagementSummary[]>([]);
  const [status, setStatus]             = useState<ScanState>("idle");
  const [canceling, setCanceling]       = useState(false);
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
      if (res.status === 401) return redirectToLogin();
      if (!res.ok) throw new Error("Could not load scans");
      const payload = (await res.json()) as ScanHistoryResponse;
      setHistoryEnabled(Boolean(payload.enabled));
      setHistory(Array.isArray(payload.scans) ? payload.scans : []);
    } catch {
      setHistoryEnabled(false);
      setHistory([]);
    }
  }, []);

  useEffect(() => {
    let mounted = true;

    fetch("/api/rules")
      .then((r) => {
        if (r.status === 401) {
          redirectToLogin();
          throw new Error("Unauthorized");
        }
        if (!r.ok) throw new Error("Could not load rules");
        return r.json();
      })
      .then((p: RuleSet) => {
        if (mounted) setRules(Array.isArray(p.rules) ? p : null);
      })
      .catch(() => { if (mounted) setRules(null); });

    fetch("/api/scans", { cache: "no-store" })
      .then((r) => {
        if (r.status === 401) {
          redirectToLogin();
          throw new Error("Unauthorized");
        }
        if (!r.ok) throw new Error("Could not load scans");
        return r.json();
      })
      .then((p: ScanHistoryResponse) => {
        if (!mounted) return;
        setHistoryEnabled(Boolean(p.enabled));
        setHistory(Array.isArray(p.scans) ? p.scans : []);
      })
      .catch(() => {
        if (!mounted) return;
        setHistoryEnabled(false);
        setHistory([]);
      });

    fetch("/api/engagements")
      .then((r) => (r.ok ? r.json() : { engagements: [] }))
      .then((p: { engagements?: EngagementSummary[] }) => {
        if (mounted) setExistingEngagements(Array.isArray(p.engagements) ? p.engagements : []);
      })
      .catch(() => { if (mounted) setExistingEngagements([]); });

    // Load scan report when navigating from history page (?scan=<id>)
    const scanId = new URLSearchParams(window.location.search).get("scan");
    if (scanId) void loadStoredScan(scanId);

    return () => { mounted = false; };
  }, []);

  const reportFindings = useMemo(() => report.findings ?? [], [report.findings]);
  const reportPages = useMemo(() => report.pages ?? [], [report.pages]);
  const ruleList = useMemo(() => rules?.rules ?? [], [rules]);

  const visibleFindings = useMemo(() => {
    const q = query.trim().toLowerCase();
    return [...reportFindings]
      .filter((f) => {
        if (severityFilter !== "all" && f.severity.toLowerCase() !== severityFilter) return false;
        if (!q) return true;
        return [f.id, f.title, f.url, f.parameter ?? "", f.location, f.evidence, f.remediation]
          .join(" ").toLowerCase().includes(q);
      })
      .sort((a, b) => compareFindings(a, b, sortMode));
  }, [query, reportFindings, severityFilter, sortMode]);

  const findingsTotalPages = Math.max(1, Math.ceil(visibleFindings.length / FINDINGS_PAGE_SIZE));
  const findingsPageItems  = visibleFindings.slice(
    (findingsPage - 1) * FINDINGS_PAGE_SIZE,
    findingsPage * FINDINGS_PAGE_SIZE
  );

  const severityCounts = useMemo(() => countBySeverity(reportFindings), [reportFindings]);
  const selectedFinding = useMemo(
    () => visibleFindings.find((f, i) => findingKey(f, i) === selectedFindingKey) ?? visibleFindings[0] ?? null,
    [selectedFindingKey, visibleFindings]
  );

  const enabledRuleCount    = ruleList.filter((r) => r.enabled !== false).length;
  const passiveRuleCount    = ruleList.filter((r) => r.mode === "passive").length;
  const activeRuleModeCount = ruleList.filter((r) => r.mode === "active").length;

  const owaspCategoriesTested = useMemo(() => {
    const set = new Set<string>();
    for (const rule of ruleList) {
      if (rule.enabled === false) continue;
      const cat = owaspFor(rule.id);
      if (cat) set.add(cat);
    }
    return set.size;
  }, [ruleList]);

  function applyProfile(profile: ProfileOption) {
    setScanProfile(profile);
    setMaxPages(scanProfiles[profile].maxPages);
    setActiveChecks(scanProfiles[profile].activeChecks);
    setScanEngine(scanProfiles[profile].engine);
  }

  async function submitScan(event: FormEvent<HTMLFormElement>) {
    event.preventDefault();

    if ((activeChecks || scanEngine === "zap") && !authorized) {
      setStatus("error");
      setMessage("Active/ZAP scan requires authorized scope confirmation");
      return;
    }

    const customHeaders = parseCustomHeaders(customHeadersText);
    const login = buildLoginConfig({
      enabled: loginFlowEnabled,
      loginUrl,
      method: loginMethod,
      usernameField: loginUsernameField,
      passwordField: loginPasswordField,
      username: loginUsername,
      password: loginPassword,
      successUrl: loginSuccessUrl,
      successText: loginSuccessText,
      failureText: loginFailureText,
      extraFieldsText: loginExtraFieldsText
    });
    const secondaryLogin = buildLoginConfig({
      enabled: loginFlowEnabled && secondAccountEnabled,
      loginUrl,
      method: loginMethod,
      usernameField: loginUsernameField,
      passwordField: loginPasswordField,
      username: secondUsername,
      password: secondPassword,
      successUrl: loginSuccessUrl,
      successText: loginSuccessText,
      failureText: loginFailureText,
      extraFieldsText: loginExtraFieldsText
    });

    if (scanEngine === "zap" && (login || Object.keys(customHeaders).length > 0)) {
      setStatus("error");
      setMessage("Authenticated scans use the Chaos engine; ZAP runs unauthenticated for now");
      return;
    }

    setStatus("running");
    setCanceling(false);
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
          profile: scanProfile,
          maxPages,
          activeChecks,
          engine: scanEngine,
          authorized,
          engagementId: engagementId.trim() || undefined,
          customerName,
          engagementName,
          authorizedBy,
          scopeHosts: parseScopeHosts(scopeHostsText),
          scopeNotes,
          customHeaders,
          login,
          secondaryLogin
        })
      });
      const payload = (await res.json()) as ScanJobResponse & { error?: string };
      if (res.status === 401) return redirectToLogin();
      if (!res.ok) throw new Error(payload.error ?? "Scan failed");

      setMessage(`Queued ${payload.scanId.slice(0, 8)}`);

      for (let attempt = 0; attempt < 3600; attempt++) {
        const scanRes = await fetch(`/api/scans/${payload.scanId}`, { cache: "no-store" });
        const stored  = (await scanRes.json()) as StoredScanReport & { error?: string };
        if (scanRes.status === 401) return redirectToLogin();
        if (!scanRes.ok) throw new Error(stored.error ?? "Could not load scan report");

        setCurrentScan(stored);
        setReport(storedToReport(stored));

        if (stored.status === "completed") {
          setStatus("done");
          setCanceling(false);
          setMessage("Complete");
          void loadHistory();
          return;
        }
        if (stored.status === "canceled") {
          setStatus("canceled");
          setCanceling(false);
          setMessage("Canceled");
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
      setCanceling(false);
      setMessage(error instanceof Error ? error.message : "Scan failed");
    }
  }

  async function loadStoredScan(scanId: string) {
    setStatus("running");
    setCanceling(false);
    setMessage("Loading report");
    setSelectedFindingKey(null);

    try {
      const res     = await fetch(`/api/scans/${scanId}`, { cache: "no-store" });
      const payload = (await res.json()) as StoredScanReport & { error?: string };
      if (res.status === 401) return redirectToLogin();
      if (!res.ok) throw new Error(payload.error ?? "Could not load scan report");

      setCurrentScan(payload);
      setReport(storedToReport(payload));
      setTarget(payload.targetUrl);
      setScanEngine(payload.scanEngine ?? payload.options.engine ?? "rulescan");
      setStatus(scanStatusToState(payload.status));
      setMessage(payload.status === "failed" ? (payload.errorMessage ?? "Scan failed") : payload.status === "canceled" ? "Canceled" : "Loaded");
    } catch (error) {
      setStatus("error");
      setMessage(error instanceof Error ? error.message : "Could not load scan report");
    }
  }

  async function cancelCurrentScan() {
    if (!currentScan?.id || canceling) return;
    setCanceling(true);
    setStatus("canceling");
    setMessage("Stopping scan");

    try {
      const res = await fetch(`/api/scans/${currentScan.id}/cancel`, {
        method: "POST",
        cache: "no-store"
      });
      const payload = (await res.json()) as StoredScanReport & { error?: string };
      if (res.status === 401) return redirectToLogin();
      if (!res.ok) throw new Error(payload.error ?? "Could not cancel scan");

      setCurrentScan(payload);
      setReport(storedToReport(payload));
      setStatus(scanStatusToState(payload.status));
      setMessage(payload.status === "canceled" ? "Canceled" : formatScanMessage(payload));
      void loadHistory();
    } catch (error) {
      setStatus("running");
      setMessage(error instanceof Error ? error.message : "Cancel failed");
    } finally {
      setCanceling(false);
    }
  }

  function downloadJsonReport() {
    if (!report.finishedAt) return;
    const blob = new Blob([JSON.stringify(report, null, 2)], { type: "application/json" });
    downloadBlob(blob, `chaos-${Date.now()}.json`);
  }

  function downloadHtmlReport() {
    if (!report.finishedAt) return;
    const blob = new Blob([renderHtmlReport(report, currentScan)], { type: "text/html" });
    downloadBlob(blob, `chaos-${Date.now()}.html`);
  }

  function downloadMarkdownReport() {
    if (!report.finishedAt) return;
    const blob = new Blob([renderMarkdownReport(report, currentScan)], { type: "text/markdown" });
    downloadBlob(blob, `chaos-${Date.now()}.md`);
  }

  function printPdfReport() {
    if (!report.finishedAt) return;
    const win = window.open("", "_blank");
    if (!win) return;
    win.document.write(renderHtmlReport(report, currentScan, { autoPrint: true }));
    win.document.close();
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
  const progressDetails = buildProgressDetails(currentScan, report, progressPhase, progressEta, activeRuleModeCount);
  const scanPlanItems = buildScanPlanItems(maxPages, activeChecks, scanEngine, authorized, activeRuleModeCount);
  const canCancelScan = Boolean(
    currentScan?.id &&
    (currentScan.status === "queued" ||
      currentScan.status === "running" ||
      status === "running" ||
      status === "canceling")
  );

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
            <span className="railBadgeValue">{enabledRuleCount} enabled</span>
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
                  <strong>{scanProfiles[profile].label}</strong>
                  <small>
                    {scanProfiles[profile].maxPages} URLs
                    {scanProfiles[profile].activeChecks ? " · active" : " · passive"}
                  </small>
                </button>
              ))}
              {scanProfile === "custom" && <span className="customProfilePill">Custom</span>}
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

            <label className="numberField" title="Maximum same-origin URLs crawled before active checks run">
              <span>URL cap</span>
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
                <option value="rulescan">Chaos</option>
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

            <div className="actionButtons">
              <button className="runButton" disabled={status === "running" || status === "canceling"} type="submit">
                {status === "running" || status === "canceling"
                  ? <Loader2 size={17} className="spin" aria-hidden="true" />
                  : <Play size={17} aria-hidden="true" />}
                Run
              </button>

              {canCancelScan && (
                <button
                  className="stopButton"
                  disabled={canceling}
                  onClick={() => void cancelCurrentScan()}
                  type="button"
                >
                  {canceling
                    ? <Loader2 size={17} className="spin" aria-hidden="true" />
                    : <Square size={15} aria-hidden="true" />}
                  Stop
                </button>
              )}
            </div>

            <div className="scanPlanBar" aria-label="Scan plan">
              {scanPlanItems.map((item) => (
                <div className={item.tone ?? ""} key={item.label}>
                  <span>{item.label}</span>
                  <strong>{item.value}</strong>
                </div>
              ))}
            </div>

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
                  One header per line - <code>Name: value</code> format -
                  Sent with every request in the scan session
                </p>
                <div className="authPanelLabel authPanelSubhead">
                  <KeyRound size={13} aria-hidden="true" />
                  <span>Login Flow</span>
                  <label className="authInlineToggle">
                    <input
                      checked={loginFlowEnabled}
                      onChange={(e) => setLoginFlowEnabled(e.target.checked)}
                      type="checkbox"
                    />
                    <span>Use</span>
                  </label>
                </div>
                {loginFlowEnabled && (
                  <div className="loginFlowGrid">
                    <label className="wide">
                      <span>Login URL</span>
                      <input value={loginUrl} onChange={(e) => setLoginUrl(e.target.value)} placeholder="/login" />
                    </label>
                    <label>
                      <span>Method</span>
                      <select value={loginMethod} onChange={(e) => setLoginMethod(e.target.value === "GET" ? "GET" : "POST")}>
                        <option value="POST">POST</option>
                        <option value="GET">GET</option>
                      </select>
                    </label>
                    <label>
                      <span>User Field</span>
                      <input value={loginUsernameField} onChange={(e) => setLoginUsernameField(e.target.value)} placeholder="username" />
                    </label>
                    <label>
                      <span>Password Field</span>
                      <input value={loginPasswordField} onChange={(e) => setLoginPasswordField(e.target.value)} placeholder="password" />
                    </label>
                    <label>
                      <span>Username</span>
                      <input value={loginUsername} onChange={(e) => setLoginUsername(e.target.value)} autoComplete="off" />
                    </label>
                    <label>
                      <span>Password</span>
                      <input value={loginPassword} onChange={(e) => setLoginPassword(e.target.value)} type="password" autoComplete="off" />
                    </label>
                    <label className="wide">
                      <span>Success URL</span>
                      <input value={loginSuccessUrl} onChange={(e) => setLoginSuccessUrl(e.target.value)} placeholder="/account" />
                    </label>
                    <label>
                      <span>Success Text</span>
                      <input value={loginSuccessText} onChange={(e) => setLoginSuccessText(e.target.value)} placeholder="Logout" />
                    </label>
                    <label>
                      <span>Failure Text</span>
                      <input value={loginFailureText} onChange={(e) => setLoginFailureText(e.target.value)} placeholder="Invalid" />
                    </label>
                    <label className="wide">
                      <span>Extra Fields</span>
                      <textarea
                        value={loginExtraFieldsText}
                        onChange={(e) => setLoginExtraFieldsText(e.target.value)}
                        placeholder={"remember=true\nscope=web"}
                        rows={2}
                        spellCheck={false}
                      />
                    </label>

                    <div className="authPanelLabel authPanelSubhead wide">
                      <KeyRound size={13} aria-hidden="true" />
                      <span>Second Account (privilege-escalation test)</span>
                      <label className="authInlineToggle">
                        <input
                          checked={secondAccountEnabled}
                          onChange={(e) => setSecondAccountEnabled(e.target.checked)}
                          type="checkbox"
                        />
                        <span>Use</span>
                      </label>
                    </div>
                    {secondAccountEnabled && (
                      <>
                        <p className="authHint wide">
                          Signs in with a second, unrelated account (same login form/URL above)
                          and re-requests whatever the first account can reach - confirms
                          horizontal privilege escalation / cross-account IDOR instead of guessing.
                        </p>
                        <label>
                          <span>Username</span>
                          <input value={secondUsername} onChange={(e) => setSecondUsername(e.target.value)} autoComplete="off" />
                        </label>
                        <label>
                          <span>Password</span>
                          <input value={secondPassword} onChange={(e) => setSecondPassword(e.target.value)} type="password" autoComplete="off" />
                        </label>
                      </>
                    )}
                  </div>
                )}
              </div>
            )}

            <div className="engagementPanel">
              <label className="wide">
                <span>Existing job</span>
                <select
                  value={engagementId}
                  onChange={(e) => {
                    const id = e.target.value;
                    setEngagementId(id);
                    const picked = existingEngagements.find((eng) => eng.id === id);
                    if (picked) {
                      setCustomerName(picked.customerName);
                      setEngagementName(picked.engagementName);
                      setScopeHostsText(picked.scopeHosts.join(", "));
                      if (picked.authorizedBy) setAuthorizedBy(picked.authorizedBy);
                    }
                  }}
                >
                  <option value="">New job</option>
                  {existingEngagements.map((eng) => (
                    <option key={eng.id} value={eng.id}>
                      {eng.customerName} — {eng.engagementName} ({eng.scanCount} scan{eng.scanCount === 1 ? "" : "s"})
                    </option>
                  ))}
                </select>
              </label>
              <label>
                <span>Customer</span>
                <input
                  value={customerName}
                  onChange={(e) => { setCustomerName(e.target.value); setEngagementId(""); }}
                  placeholder="Acme Corp"
                />
              </label>
              <label>
                <span>Engagement</span>
                <input
                  value={engagementName}
                  onChange={(e) => { setEngagementName(e.target.value); setEngagementId(""); }}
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
              {progressDetails.meta.map((item) => (
                <span className={item.tone ?? ""} key={`${item.label}-${item.value}`}>
                  <em>{item.label}</em>
                  {item.value}
                </span>
              ))}
            </div>
            <div className="progressTrack">
              <span style={{ width: `${Math.min(100, Math.max(0, progressPercent))}%` }} />
            </div>
            <div className="progressDetails">
              {progressDetails.stats.map((item) => (
                <div className={item.tone ?? ""} key={item.label}>
                  <span>{item.label}</span>
                  <strong>{item.value}</strong>
                </div>
              ))}
            </div>
          </section>
        )}

        <section className="metricStrip" aria-label="Finding totals">
          <Metric title="Critical" value={severityCounts.critical} severity="critical" />
          <Metric title="High"     value={severityCounts.high}     severity="high" />
          <Metric title="Medium"   value={severityCounts.medium}   severity="medium" />
          <Metric title="Low"      value={severityCounts.low}      severity="low" />
          <Metric title="Rules"    value={enabledRuleCount}        severity="info" />
        </section>

        <div className="coverageLine">
          <ShieldCheck size={13} aria-hidden="true" />
          {enabledRuleCount} checks enabled ({passiveRuleCount} passive · {activeRuleModeCount} active)
          {" - "}{owaspCategoriesTested}/10 OWASP Top 10 categories covered
        </div>

        <section className="workGrid">
          <section className="surface resultsSurface">
            <div className="surfaceHeader">
              <div>
                <h2>Findings</h2>
                <span>
                {visibleFindings.length} of {reportFindings.length} findings
                {findingsTotalPages > 1 && ` · page ${findingsPage}/${findingsTotalPages}`}
              </span>
              </div>
              <div className="headerActions">
                <button className="iconButton iconButtonAccent" onClick={printPdfReport} disabled={!report.finishedAt} title="Print / Save as PDF">
                  <Printer size={17} aria-hidden="true" />
                </button>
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
              <div className="tableHead tableHeadCvss">
                <span>Severity</span>
                <span>Finding</span>
                <span>CVSS</span>
                <span>Confidence</span>
                <span>Location</span>
              </div>

              {findingsPageItems.map((finding, index) => {
                const index_ = (findingsPage - 1) * FINDINGS_PAGE_SIZE + index;
                const key = findingKey(finding, index_);
                return (
                  <button
                    className={`findingRecord findingRecordCvss ${selectedFinding === finding ? "selected" : ""}`}
                    key={key}
                    onClick={() => setSelectedFindingKey(key)}
                    type="button"
                  >
                    <SeverityBadge severity={finding.severity} />
                    <div className="findingName">
                      <strong>{finding.title}</strong>
                      <code>{finding.url}</code>
                    </div>
                    <span className={`cvssCell sev-${String(finding.severity).toLowerCase()}`}>{cvssLabel(finding.severity)}</span>
                    <span className="confidence">{finding.confidence}</span>
                    <span className="location">{finding.parameter ?? finding.location}</span>
                  </button>
                );
              })}

              {visibleFindings.length === 0 && (
                <EmptyState status={status} hasReport={reportFindings.length > 0} />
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
                  <div className="detailTags">
                    <SeverityBadge severity={selectedFinding.severity} />
                    <span className={`cvssTag sev-${String(selectedFinding.severity).toLowerCase()}`}>
                      CVSS {cvssLabel(selectedFinding.severity)}
                    </span>
                    {cweFor(selectedFinding.id) && <span className="taxTag">{cweFor(selectedFinding.id)}</span>}
                    {owaspFor(selectedFinding.id) && <span className="taxTag">OWASP {owaspFor(selectedFinding.id)}</span>}
                  </div>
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

            <section className="surface scanLogSurface">
              <div className="surfaceHeader compact">
                <div>
                  <h2>Scan Log</h2>
                  <span>{currentScan?.progressLog?.length ?? 0} events</span>
                </div>
                <Clock3 size={17} aria-hidden="true" />
              </div>
              <ScanLogTimeline events={currentScan?.progressLog ?? []} />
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
                <ContextStat icon={<FileCode2 size={16} />}         label="URLs"     value={reportPages.length.toString()} />
                <ContextStat icon={<Database size={16} />}          label="Findings"  value={reportFindings.length.toString()} />
                <ContextStat icon={<SlidersHorizontal size={16} />} label="Passive"  value={passiveRuleCount.toString()} />
                <ContextStat icon={<Activity size={16} />}          label="Active"   value={activeRuleModeCount.toString()} />
              </div>
              <div className="crawlList">
                {reportPages.slice(0, 4).map((page) => (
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
                {reportPages.length === 0 && <div className="mutedBlock">No crawl data</div>}
              </div>
            </section>
          </aside>
        </section>
      </section>
    </main>
  );
}

/* Helper functions */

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

type LoginConfigInput = {
  enabled: boolean;
  loginUrl: string;
  method: "POST" | "GET";
  usernameField: string;
  passwordField: string;
  username: string;
  password: string;
  successUrl: string;
  successText: string;
  failureText: string;
  extraFieldsText: string;
};

function buildLoginConfig(input: LoginConfigInput) {
  if (!input.enabled) return null;

  const loginUrl = input.loginUrl.trim();
  const usernameField = input.usernameField.trim() || "username";
  const passwordField = input.passwordField.trim() || "password";
  const username = input.username.trim();

  if (!loginUrl || !username || !input.password) return null;

  return {
    loginUrl,
    method: input.method,
    usernameField,
    passwordField,
    username,
    password: input.password,
    extraFields: parseKeyValueLines(input.extraFieldsText),
    successUrl: input.successUrl.trim() || null,
    successText: input.successText.trim() || null,
    failureText: input.failureText.trim() || null
  };
}

function parseKeyValueLines(text: string): Record<string, string> {
  const values: Record<string, string> = {};
  for (const line of text.split("\n")) {
    const idx = line.indexOf("=");
    if (idx > 0) {
      const name = line.slice(0, idx).trim();
      const value = line.slice(idx + 1).trim();
      if (name) values[name] = value;
    }
  }
  return values;
}

function redirectToLogin() {
  if (typeof window === "undefined") return;
  const from = `${window.location.pathname}${window.location.search}`;
  window.location.replace(`/login?from=${encodeURIComponent(from)}`);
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
    pages: Array.isArray(payload.pages) ? payload.pages : [],
    findings: Array.isArray(payload.findings) ? payload.findings : []
  };
}

function formatScanMessage(scan: StoredScanReport) {
  const percent = scan.progressPercent ?? 0;
  const phase = scan.progressPhase ?? scan.status;
  return `${percent}% ${phase}`;
}

function scanStatusToState(value: string): ScanState {
  if (value === "completed") return "done";
  if (value === "failed") return "error";
  if (value === "canceled") return "canceled";
  return "running";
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

type ProgressItem = {
  label: string;
  value: string;
  tone?: "warn" | "stale";
};

function buildScanPlanItems(
  maxPages: number,
  activeChecks: boolean,
  engine: string,
  authorized: boolean,
  activeRuleModeCount: number
): ProgressItem[] {
  const activeRuleLabel = activeRuleModeCount > 0 ? `${activeRuleModeCount} active rules` : "Active rules";
  const workload = engine === "zap"
    ? "ZAP spider/ascan"
    : activeChecks
      ? activeRuleLabel
      : "Passive rules";

  return [
    { label: "Surface", value: `${maxPages} URL cap` },
    { label: "Engine", value: formatEngineName(engine) },
    { label: "Mode", value: activeChecks ? "Active" : "Passive", tone: activeChecks ? "warn" : undefined },
    { label: "Workload", value: workload, tone: activeChecks || engine === "zap" ? "warn" : undefined },
    { label: "Scope", value: authorized ? "Authorized" : "Passive only", tone: activeChecks && !authorized ? "warn" : undefined }
  ];
}

function buildProgressDetails(
  scan: StoredScanReport | null,
  report: ScanReport,
  phase: string,
  eta: string,
  activeRuleModeCount: number
): { meta: ProgressItem[]; stats: ProgressItem[] } {
  const engine = scan?.scanEngine ?? report.options.engine ?? "rulescan";
  const mode = scan?.options.activeChecks ?? report.options.activeChecks ? "active" : "passive";
  const pagesSeen = scan?.pagesSeen ?? report.pages.length;
  const maxPages = scan?.estimatedTotalPages ?? scan?.options.maxPages ?? report.options.maxPages;
  const startedAt = scan?.startedAt ?? report.startedAt;
  const lastProgressAt = scan?.lastProgressAt ?? scan?.updatedAt ?? null;
  const activeStep = parseActiveStep(scan?.progressMessage ?? phase);
  const activeRuleLabel = activeRuleModeCount > 0 ? `${activeRuleModeCount} active rules` : "Active rules";
  const phaseLabel = phase.startsWith("active:")
    ? friendlyCheckName(phase.slice("active:".length))
    : friendlyCheckName(phase);

  const meta: ProgressItem[] = [
    { label: "Engine", value: formatEngineName(engine) },
    { label: "Mode", value: mode === "active" ? "Active" : "Passive", tone: mode === "active" ? "warn" : undefined },
    { label: "ETA", value: eta }
  ];

  const stats: ProgressItem[] = [
    { label: "Current work", value: activeStep?.name ?? phaseLabel },
    { label: "Rule", value: activeStep ? `${activeStep.current}/${activeStep.total}` : phase },
    { label: "URLs", value: `${pagesSeen}/${maxPages}` },
    { label: "Elapsed", value: startedAt ? durationSince(startedAt) : "pending" },
    { label: "Last update", value: freshnessLabel(lastProgressAt), tone: freshnessTone(lastProgressAt) }
  ];

  if (mode === "active" && engine === "rulescan") {
    stats.push({ label: "Workload", value: activeRuleLabel, tone: "warn" });
  } else if (engine === "zap") {
    stats.push({ label: "Workload", value: "ZAP spider/ascan", tone: "warn" });
  }

  return { meta, stats };
}

function parseActiveStep(message: string): { current: number; total: number; name: string } | null {
  const match = message.match(/active check\s+(\d+)\/(\d+):\s*(.+)$/i);
  if (!match) return null;
  return {
    current: Number(match[1]),
    total: Number(match[2]),
    name: friendlyCheckName(match[3])
  };
}

function friendlyCheckName(value: string) {
  return value
    .replace(/^active:/, "")
    .replace(/_probe$/i, "")
    .replace(/_/g, " ")
    .trim()
    .replace(/\s+/g, " ")
    .replace(/\b\w/g, (char) => char.toUpperCase());
}

function formatEngineName(value: string) {
  return value === "zap" ? "ZAP" : "Chaos";
}

function durationSince(value: string) {
  const started = new Date(value).getTime();
  if (Number.isNaN(started)) return "pending";
  return formatDuration(Math.max(0, Math.round((Date.now() - started) / 1000)));
}

function freshnessLabel(value: string | null) {
  if (!value) return "pending";
  const last = new Date(value).getTime();
  if (Number.isNaN(last)) return "pending";
  const seconds = Math.max(0, Math.round((Date.now() - last) / 1000));
  return seconds < 15 ? "now" : `${formatDuration(seconds)} ago`;
}

function freshnessTone(value: string | null): "stale" | undefined {
  if (!value) return undefined;
  const last = new Date(value).getTime();
  if (Number.isNaN(last)) return undefined;
  return Date.now() - last > 120_000 ? "stale" : undefined;
}

function formatDuration(seconds: number) {
  if (seconds < 60) return `${seconds}s`;
  const minutes = Math.floor(seconds / 60);
  const rest = seconds % 60;
  if (minutes < 60) return `${minutes}m ${rest}s`;
  const hours = Math.floor(minutes / 60);
  const minuteRest = minutes % 60;
  return `${hours}h ${minuteRest}m`;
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

function ScanLogTimeline({ events }: { events: NonNullable<StoredScanReport["progressLog"]> }) {
  const recentEvents = events.slice(-80).reverse();
  if (recentEvents.length === 0) {
    return <div className="mutedBlock">No scan events</div>;
  }

  return (
    <div className="scanLogList">
      {recentEvents.map((event) => (
        <div className="scanLogRecord" key={event.id}>
          <span className="scanLogPercent">{event.percent}%</span>
          <div>
            <strong>{event.message || friendlyCheckName(event.phase)}</strong>
            <span>
              {friendlyCheckName(event.phase)} · {event.pagesSeen}/{event.estimatedTotalPages} URLs · {formatTime(event.createdAt)}
            </span>
          </div>
        </div>
      ))}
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
      {(finding.evidenceRequest || finding.evidenceResponse) && (
        <div>
          <dt>Raw evidence</dt>
          <dd>
            {finding.evidenceRequest && (
              <details className="rawEvidenceBlock">
                <summary>Request</summary>
                <pre>{finding.evidenceRequest}</pre>
              </details>
            )}
            {finding.evidenceResponse && (
              <details className="rawEvidenceBlock">
                <summary>Response</summary>
                <pre>{finding.evidenceResponse}</pre>
              </details>
            )}
          </dd>
        </div>
      )}
    </dl>
  );
}

function EmptyState({ status, hasReport }: { status: ScanState; hasReport: boolean }) {
  if (status === "running" || status === "canceling") {
    return (
      <div className="emptyState">
        <Loader2 size={21} className="spin" aria-hidden="true" />
        <span>Scanning…</span>
      </div>
    );
  }
  if (status === "canceled") {
    return (
      <div className="emptyState">
        <Square size={18} aria-hidden="true" />
        <span>Scan canceled</span>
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

const REPORT_SEV: Record<string, { fg: string; bg: string; label: string }> = {
  critical: { fg: "#b42318", bg: "#fdecec", label: "Critical" },
  high:     { fg: "#c2410c", bg: "#fdf0e8", label: "High" },
  medium:   { fg: "#b45309", bg: "#fdf6e3", label: "Medium" },
  low:      { fg: "#15803d", bg: "#e9f9ef", label: "Low" },
  info:     { fg: "#1d4ed8", bg: "#e8effd", label: "Info" }
};

function renderHtmlReport(
  report: ScanReport,
  scan: StoredScanReport | null,
  opts: { autoPrint?: boolean } = {}
) {
  const order = ["critical", "high", "medium", "low", "info"] as const;
  const counts = order.reduce<Record<string, number>>((acc, s) => {
    acc[s] = report.findings.filter((f) => f.severity === s).length;
    return acc;
  }, {});
  const total = report.findings.length;
  const risk = order.find((s) => counts[s] > 0) ?? "low";
  const riskLabel = total === 0 ? "CLEAN" : REPORT_SEV[risk].label.toUpperCase();
  const riskColor = total === 0 ? "#15803d" : REPORT_SEV[risk].fg;

  let host = report.target;
  try { host = new URL(report.target).hostname; } catch { /* keep raw */ }

  const fmtDate = (iso?: string) => {
    if (!iso) return "—";
    const d = new Date(iso);
    return isNaN(d.getTime()) ? "—" : d.toUTCString().replace("GMT", "UTC");
  };

  const bar = total === 0
    ? `<div style="height:10px;border-radius:999px;background:#e9f9ef"></div>`
    : `<div style="display:flex;height:10px;border-radius:999px;overflow:hidden;background:#eef2f6">` +
      order.filter((s) => counts[s] > 0).map((s) =>
        `<div style="width:${(counts[s] / total) * 100}%;background:${REPORT_SEV[s].fg}"></div>`
      ).join("") + `</div>`;

  const chips = order.map((s) => `
      <div style="flex:1;min-width:96px;border:1px solid #e6ebf1;border-radius:10px;padding:14px 16px;text-align:center;background:${counts[s] > 0 ? REPORT_SEV[s].bg : "#fff"}">
        <div style="font-size:10px;letter-spacing:1.5px;text-transform:uppercase;font-weight:700;color:${REPORT_SEV[s].fg}">${REPORT_SEV[s].label}</div>
        <div style="font-size:26px;font-weight:800;margin-top:4px;color:${counts[s] > 0 ? REPORT_SEV[s].fg : "#c3cad3"}">${counts[s]}</div>
      </div>`).join("");

  const sorted = [...report.findings].sort(
    (a, b) => (severityOrder[b.severity] ?? 0) - (severityOrder[a.severity] ?? 0)
  );

  const findingCards = sorted.length === 0
    ? `<div style="border:1px solid #bfe6cd;background:#e9f9ef;border-radius:10px;padding:22px;text-align:center;color:#15803d;font-weight:600">No security issues were detected during this scan.</div>`
    : sorted.map((f, i) => {
      const sv = REPORT_SEV[f.severity] ?? REPORT_SEV.info;
      const refs = (f.references ?? []).length
        ? `<div class="fld"><div class="lbl">References</div><div style="font-size:12px;color:#1d4ed8;word-break:break-all">${f.references.map((r) => escapeHtml(r)).join(" · ")}</div></div>`
        : "";
      return `
      <div class="card">
        <div class="cardHead" style="background:${sv.fg}">
          <span>${String(i + 1).padStart(2, "0")} · ${escapeHtml(f.title)}</span>
          <span class="sevTag">${escapeHtml(f.severity)}</span>
        </div>
        <div class="cardBody">
          <div class="grid2">
            <div class="fld"><div class="lbl">URL</div><div class="val" style="word-break:break-all">${escapeHtml(f.url)}</div></div>
            <div class="fld"><div class="lbl">Location</div><div class="val">${escapeHtml(f.location ?? "—")}${f.parameter ? " → " + escapeHtml(f.parameter) : ""}</div></div>
          </div>
          <div class="fld"><div class="lbl">Confidence</div><div class="val" style="text-transform:capitalize">${escapeHtml(f.confidence ?? "—")}</div></div>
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

  const evidenceEntries = sorted
    .map((f, i) => ({ f, num: i + 1 }))
    .filter(({ f }) => f.evidenceRequest || f.evidenceResponse);

  const evidenceAppendix = evidenceEntries.length === 0 ? "" : `
      <div class="section">
        <div class="h">Evidence Appendix</div>
        ${evidenceEntries.map(({ f, num }) => `
          <div class="card">
            <div class="cardHead" style="background:#334155">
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
        <td style="word-break:break-all;color:#1d4ed8">${escapeHtml(p.url)}</td>
        <td style="font-weight:700;color:${p.status >= 400 ? "#b42318" : "#15803d"}">${p.status}</td>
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
      .noprint { position: sticky; top: 0; display: flex; justify-content: flex-end; gap: 10px; padding: 12px 16px; background: #0c1119; }
      .noprint button { font: inherit; font-weight: 700; font-size: 13px; border: 0; border-radius: 8px; padding: 9px 18px; background: #2dd4bf; color: #04231e; cursor: pointer; }
      @media print { .noprint { display: none; } body { background: #fff; } }
      .cover { background: linear-gradient(135deg,#0b1220 0%,#0e2a2a 55%,#0f3d3a 100%); color: #e6edf3; padding: 46px 48px 40px; }
      .brand { display: flex; align-items: center; gap: 12px; }
      .mark { width: 40px; height: 40px; border-radius: 10px; background: rgba(45,212,191,0.16); display: flex; align-items: center; justify-content: center; }
      .brand .name { font-size: 24px; font-weight: 800; letter-spacing: -0.5px; }
      .eyebrow { font-size: 11px; letter-spacing: 3px; text-transform: uppercase; color: #7f93a8; }
      .coverRow { display: flex; justify-content: space-between; align-items: flex-start; }
      .conf { text-align: right; font-size: 12px; color: #7f93a8; }
      .coverTarget { margin-top: 30px; padding-top: 22px; border-top: 1px solid rgba(255,255,255,0.12); }
      .coverTarget .t { font-size: 20px; font-weight: 700; color: #5eead4; word-break: break-all; }
      .riskPill { display: inline-block; margin-top: 16px; border-radius: 8px; padding: 8px 18px; font-weight: 800; font-size: 15px; letter-spacing: 1px; background: ${riskColor}; color: #fff; }
      .section { padding: 30px 48px 8px; }
      .h { font-size: 11px; letter-spacing: 2.5px; text-transform: uppercase; color: #64748b; font-weight: 700; margin-bottom: 14px; }
      .chips { display: flex; gap: 10px; flex-wrap: wrap; margin-bottom: 18px; }
      .stats { display: flex; gap: 26px; flex-wrap: wrap; background: #f8fafc; border: 1px solid #e6ebf1; border-radius: 10px; padding: 16px 22px; }
      .stats .k { font-size: 10px; letter-spacing: 1px; text-transform: uppercase; color: #64748b; }
      .stats .v { font-size: 17px; font-weight: 700; margin-top: 2px; }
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
      .foot { margin-top: 24px; background: #0c1119; color: #7f93a8; padding: 22px 48px; display: flex; justify-content: space-between; align-items: center; font-size: 12px; }
      .foot .cta { color: #5eead4; font-weight: 700; }
    </style>
  </head>
  <body>
    <div class="sheet">
      <div class="noprint"><button onclick="window.print()">⬇ Save as PDF</button></div>

      <div class="cover">
        <div class="coverRow">
          <div class="brand">
            <span class="mark"><svg width="22" height="22" viewBox="0 0 24 24" fill="none" stroke="#2dd4bf" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><path d="M12 22s8-4 8-10V5l-8-3-8 3v7c0 6 8 10 8 10z"/></svg></span>
            <div>
              <div class="eyebrow">Security Assessment</div>
              <div class="name">Chaos</div>
            </div>
          </div>
          <div class="conf"><div style="color:#ccd6f6;font-weight:700;margin-bottom:4px">CONFIDENTIAL</div>${fmtDate(report.startedAt)}</div>
        </div>
        <div class="coverTarget">
          <div class="eyebrow" style="margin-bottom:6px">Target</div>
          <div class="t">${escapeHtml(report.target)}</div>
          <div class="riskPill">RISK: ${riskLabel}</div>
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
      </div>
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
        <div style="text-align:right"><div style="color:#ccd6f6">${escapeHtml(host)}</div><div>${fmtDate(report.startedAt)}</div></div>
      </div>
    </div>
    ${autoPrint}
  </body>
</html>`;
}

function renderMarkdownReport(report: ScanReport, scan: StoredScanReport | null = null) {
  const lines = [
    "# Chaos Security Assessment Report",
    "",
    `**Target:** \`${report.target}\``,
    `**Engine:** \`${report.options.engine ?? "rulescan"}\``,
    ...(report.options.activeChecks || report.options.engine === "zap"
      ? ["**Assessment note:** Active findings are automated scanner results and should be validated before final risk acceptance."]
      : []),
    `**Started:** ${report.startedAt || "n/a"}`,
    `**Finished:** ${report.finishedAt || "n/a"}`,
    `**URLs:** ${report.pages.length}`,
    `**Findings:** ${report.findings.length}`,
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
    lines.push(`- **CVSS:** ${cvssLabel(finding.severity)}`);
    if (cweFor(finding.id)) lines.push(`- **CWE:** ${cweFor(finding.id)}`);
    if (owaspFor(finding.id)) lines.push(`- **OWASP:** ${owaspFor(finding.id)}`);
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

  const evidenceEntries = report.findings
    .map((f, i) => ({ f, num: i + 1 }))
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
