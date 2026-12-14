"use client";

import {
  Activity,
  AlertTriangle,
  Briefcase,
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
import { FormEvent, useCallback, useEffect, useEffectEvent, useMemo, useState } from "react";
import { NavRail } from "@/components/NavRail";
import { Pagination } from "@/components/Pagination";
import { Select } from "@/components/Select";
import {
  buildRiskSnapshot,
  remediationPriority,
  riskFromCounts,
  riskToneClass,
  type RiskLevel,
  validationLabel
} from "@/lib/risk";
import {
  ASSESSMENT_STANDARDS,
  buildStandardChecklist,
  getAssessmentStandard,
  type AssessmentStandardId,
  validateStandardPreflight
} from "@/lib/standards";
import { cvssLabel, cweFor, impactFor, owaspFor } from "@/lib/taxonomy";
import { buildLoginConfig, parseCustomHeaders } from "@/lib/credentials";
import {
  downloadBlob,
  renderHtmlReport,
  renderMarkdownReport,
  type ExternalEvidenceSummary
} from "@/lib/report";
import type {
  CredentialProfileList,
  CredentialProfileSummary,
  EngagementSummary,
  ExternalEvidenceSource,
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
type SeverityFilter = "all" | "critical" | "high" | "medium" | "low" | "info";
type SortMode = "severity" | "title" | "confidence" | "location";
type InspectorTab = "evidence" | "remediation" | "references" | "raw";

const severityOrder: Record<string, number> = {
  critical: 5, high: 4, medium: 3, low: 2, info: 1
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
  const [assessmentStandard, setAssessmentStandard] = useState<AssessmentStandardId>("client_acceptance");
  const [maxPages, setMaxPages]       = useState(getAssessmentStandard("client_acceptance").defaults.maxPages);
  const [activeChecks, setActiveChecks] = useState(getAssessmentStandard("client_acceptance").defaults.activeChecks);
  const [scanEngine, setScanEngine]     = useState("rulescan");
  const [authorized, setAuthorized]     = useState(getAssessmentStandard("client_acceptance").defaults.authorized);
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
  const [credentialProfiles, setCredentialProfiles] = useState<CredentialProfileSummary[]>([]);
  const [credentialProfileId, setCredentialProfileId] = useState("");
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
  // Collapsed by default so a quick scan doesn't front-load six compliance
  // fields; starts expanded if a job was already picked (e.g. arriving via
  // the Jobs page "Run new scan" link, which prefills these via ?query params).
  //
  // This lazy initializer legitimately differs between the server render
  // (window is undefined, so always `false`) and the client's first render
  // (reads the real URL). That's only safe here because the panel this
  // gates is now *always* rendered and toggled via CSS (see `jobPanel`
  // below), not conditional JSX -- a text/attribute-level mismatch, which
  // React repairs with a warning, not a crash. It was NOT safe when this
  // gated `{jobExpanded && <div>...</div>}` directly: that made the
  // client's first render produce a different DOM *shape* than the server
  // (a whole extra subtree instead of nothing), which crashes React's
  // hydration reconciliation (`insertBefore ... not a child of this node`)
  // instead of just warning.
  const [jobExpanded, setJobExpanded] = useState(() =>
    Boolean(engagementId || customerName || engagementName || authorizedBy || scopeHostsText || scopeNotes)
  );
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

  const openScanFromUrl = useEffectEvent((scanId: string) => void loadStoredScan(scanId));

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

    fetch("/api/credential-profiles", { cache: "no-store" })
      .then((r) => (r.ok ? r.json() : { profiles: [] }))
      .then((p: Partial<CredentialProfileList>) => {
        if (mounted) setCredentialProfiles(Array.isArray(p.profiles) ? p.profiles : []);
      })
      .catch(() => { if (mounted) setCredentialProfiles([]); });

    fetch("/api/engagements")
      .then((r) => (r.ok ? r.json() : { engagements: [] }))
      .then((p: { engagements?: EngagementSummary[] }) => {
        if (mounted) setExistingEngagements(Array.isArray(p.engagements) ? p.engagements : []);
      })
      .catch(() => { if (mounted) setExistingEngagements([]); });

    // Load scan report when navigating from history page (?scan=<id>)
    const scanId = new URLSearchParams(window.location.search).get("scan");
    if (scanId) openScanFromUrl(scanId);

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
  const riskSnapshot = useMemo(
    () => buildRiskSnapshot(reportFindings, reportPages),
    [reportFindings, reportPages]
  );
  const selectedStandard = useMemo(
    () => getAssessmentStandard(assessmentStandard),
    [assessmentStandard]
  );
  const parsedScopeHosts = useMemo(() => parseScopeHosts(scopeHostsText), [scopeHostsText]);
  // Most standards require job/scope fields that are empty on a fresh page
  // load, so forcing the panel open whenever they're unmet would keep it
  // permanently expanded for the common case - defeating the point of
  // making it collapsible. Instead this only flags the (still collapsed by
  // default) toggle button; the existing standardIssue banner above already
  // states the specific missing field, and submission is still blocked
  // by the same preflight check regardless of panel visibility.
  const jobFieldsRequired = useMemo(
    () =>
      (selectedStandard.requirements.authorizedBy && authorizedBy.trim().length === 0) ||
      (selectedStandard.requirements.scopeHosts && parsedScopeHosts.length === 0),
    [authorizedBy, parsedScopeHosts, selectedStandard]
  );
  const usableProfiles = useMemo(
    () => credentialProfiles.filter(
      (profile) => !profile.engagementId || !engagementId || profile.engagementId === engagementId
    ),
    [credentialProfiles, engagementId]
  );
  const selectedProfile = useMemo(
    () => usableProfiles.find((profile) => profile.id === credentialProfileId) ?? null,
    [credentialProfileId, usableProfiles]
  );
  const hasAuthMaterial = useMemo(
    () => Boolean(selectedProfile) || hasConfiguredAuthMaterial({
      customHeadersText,
      loginFlowEnabled,
      loginUrl,
      loginUsername,
      loginPassword
    }),
    [customHeadersText, loginFlowEnabled, loginPassword, loginUrl, loginUsername, selectedProfile]
  );
  const standardChecklist = useMemo(
    () => buildStandardChecklist(assessmentStandard, report, currentScan, { hasAuthMaterial }),
    [assessmentStandard, currentScan, hasAuthMaterial, report]
  );
  const externalEvidenceSummaries = useMemo(
    () => (currentScan?.externalEvidenceSources ?? []).map(externalSourceToSummary),
    [currentScan]
  );
  const standardPreflightIssues = useMemo(
    () => validateStandardPreflight(assessmentStandard, {
      activeChecks,
      engine: scanEngine,
      authorized,
      authorizedBy,
      scopeHosts: parsedScopeHosts,
      hasAuthMaterial,
      maxPages
    }),
    [activeChecks, assessmentStandard, authorized, authorizedBy, hasAuthMaterial, maxPages, parsedScopeHosts, scanEngine]
  );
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

  function applyAssessmentStandard(standardId: AssessmentStandardId) {
    const standard = getAssessmentStandard(standardId);
    setAssessmentStandard(standardId);
    setMaxPages(standard.defaults.maxPages);
    setActiveChecks(standard.defaults.activeChecks);
    setScanEngine(standard.defaults.engine);
    setAuthorized(standard.defaults.authorized);
    if (standard.requirements.authMaterial) setAuthExpanded(true);
  }

  async function submitScan(event: FormEvent<HTMLFormElement>) {
    event.preventDefault();

    if ((activeChecks || scanEngine === "zap" || scanEngine === "nmap" || scanEngine === "nikto") && !authorized) {
      setStatus("error");
      setMessage("Active/ZAP/Nmap/Nikto scan requires authorized scope confirmation");
      return;
    }

    const useProfile = Boolean(selectedProfile);
    const customHeaders = useProfile ? {} : parseCustomHeaders(customHeadersText);
    const login = useProfile ? null : buildLoginConfig({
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
    const secondaryLogin = useProfile ? null : buildLoginConfig({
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

    const standardIssues = validateStandardPreflight(assessmentStandard, {
      activeChecks,
      engine: scanEngine,
      authorized,
      authorizedBy,
      scopeHosts: parseScopeHosts(scopeHostsText),
      hasAuthMaterial: useProfile || Object.keys(customHeaders).length > 0 || Boolean(login),
      maxPages
    });
    if (standardIssues.length > 0) {
      setStatus("error");
      setMessage(`Standard gate: ${standardIssues[0]}`);
      return;
    }

    if (scanEngine !== "rulescan" && (useProfile || login || Object.keys(customHeaders).length > 0)) {
      setStatus("error");
      setMessage("Authenticated scans use the Chaos engine; ZAP/Nmap/Nikto run unauthenticated for now");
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
          // maxPages/activeChecks/engine below are always explicit, so this
          // just needs to be a value the backend's scan_profile_defaults()
          // recognizes without imposing its own defaults over them.
          profile: "custom",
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
          secondaryLogin,
          credentialProfileId: selectedProfile?.id
        })
      });
      const payload = (await res.json()) as ScanJobResponse & { error?: string };
      if (res.status === 401) return redirectToLogin();
      if (!res.ok) throw new Error(payload.error ?? "Scan failed");

      setMessage(`Queued ${payload.scanId.slice(0, 8)}`);
      await followScan(payload.scanId);
    } catch (error) {
      setStatus("error");
      setCanceling(false);
      setMessage(error instanceof Error ? error.message : "Scan failed");
    }
  }

  async function followScan(scanId: string) {
    for (let attempt = 0; attempt < 3600; attempt++) {
      const scanRes = await fetch(`/api/scans/${scanId}`, { cache: "no-store" });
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

      setStatus("running");
      setMessage(formatScanMessage(stored));
      await new Promise((resolve) => setTimeout(resolve, 1000));
    }

    throw new Error("Scan is still running. Open it from History.");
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
      if (payload.status === "queued" || payload.status === "running") {
        await followScan(scanId);
        return;
      }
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
    const blob = new Blob([renderHtmlReport(report, currentScan, { standardId: assessmentStandard, hasAuthMaterial, externalEvidenceSources: externalEvidenceSummaries })], { type: "text/html" });
    downloadBlob(blob, `chaos-${Date.now()}.html`);
  }

  function downloadMarkdownReport() {
    if (!report.finishedAt) return;
    const blob = new Blob([renderMarkdownReport(report, currentScan, assessmentStandard, hasAuthMaterial, externalEvidenceSummaries)], { type: "text/markdown" });
    downloadBlob(blob, `chaos-${Date.now()}.md`);
  }

  function printPdfReport() {
    if (!report.finishedAt) return;
    const win = window.open("", "_blank");
    if (!win) return;
    win.document.write(renderHtmlReport(report, currentScan, { autoPrint: true, standardId: assessmentStandard, hasAuthMaterial, externalEvidenceSources: externalEvidenceSummaries }));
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
            <div className="pageStatus">
              <span className={`stateDot ${status}`} />
              <strong>{message}</strong>
              <span className="pageStatusMeta">{historyEnabled ? "PostgreSQL" : "Memory"}</span>
            </div>
          </div>

          <form className="scanCommand" onSubmit={submitScan}>
            <div className="standardRail">
              <label className="standardSelect">
                <span>Testing Standard</span>
                <Select
                  ariaLabel="Testing Standard"
                  value={assessmentStandard}
                  onChange={(v) => applyAssessmentStandard(v as AssessmentStandardId)}
                  options={ASSESSMENT_STANDARDS.map((standard) => ({
                    value: standard.id,
                    label: standard.label
                  }))}
                />
              </label>
              <div className="standardSynopsis">
                <strong>{selectedStandard.shortLabel}</strong>
                <span>{selectedStandard.summary}</span>
              </div>
              {standardPreflightIssues.length > 0 && (
                <div className="standardIssue">
                  {standardPreflightIssues[0]}
                </div>
              )}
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
                onChange={(e) => setMaxPages(Number(e.target.value))}
              />
            </label>

            <label className="engineField">
              <span>Engine</span>
              <Select
                ariaLabel="Engine"
                value={scanEngine}
                onChange={(v) => setScanEngine(v)}
                options={[
                  { value: "rulescan", label: "Chaos" },
                  { value: "zap", label: "ZAP" },
                  { value: "nmap", label: "Nmap" },
                  { value: "nikto", label: "Nikto" }
                ]}
              />
            </label>

            <label className="checkField">
              <input
                type="checkbox"
                checked={activeChecks}
                onChange={(e) => setActiveChecks(e.target.checked)}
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
              className={`authToggle iconOnly ${authExpanded ? "active" : ""}`}
              onClick={() => setAuthExpanded((v) => !v)}
              title="Custom authentication headers"
              aria-label="Custom authentication headers"
            >
              <KeyRound size={15} aria-hidden="true" />
            </button>

            <button
              type="button"
              className={`authToggle iconOnly ${jobExpanded ? "active" : ""} ${
                !jobExpanded && jobFieldsRequired ? "needsAttention" : ""
              }`}
              onClick={() => setJobExpanded((v) => !v)}
              aria-label="Job, customer, and compliance scope fields"
              title={
                jobFieldsRequired
                  ? "Job, customer, and compliance scope fields (required by the selected standard)"
                  : "Job, customer, and compliance scope fields"
              }
            >
              <Briefcase size={15} aria-hidden="true" />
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
                {usableProfiles.length > 0 && (
                  <div className="profilePicker">
                    <div className="authPanelLabel">
                      <KeyRound size={13} aria-hidden="true" />
                      <span>Saved Auth Profile</span>
                    </div>
                    <Select
                      ariaLabel="Saved auth profile"
                      value={selectedProfile ? credentialProfileId : ""}
                      onChange={setCredentialProfileId}
                      options={[
                        { value: "", label: "None - enter credentials below" },
                        ...usableProfiles.map((profile) => ({
                          value: profile.id,
                          label: profileOptionLabel(profile)
                        }))
                      ]}
                    />
                    {selectedProfile && (
                      <p className="authHint">
                        Uses the encrypted credentials saved in this profile
                        {selectedProfile.lastValidationOk === false && " (last validation failed - re-check it on the Auth Profiles page)"}.
                        Manage profiles on the <a href="/profiles">Auth Profiles</a> page.
                      </p>
                    )}
                  </div>
                )}
                {!selectedProfile && (
                <>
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
                      <Select
                        ariaLabel="Login method"
                        value={loginMethod}
                        onChange={(v) => setLoginMethod(v)}
                        options={[
                          { value: "POST", label: "POST" },
                          { value: "GET", label: "GET" }
                        ]}
                      />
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
                </>
                )}
              </div>
            )}

            {
              // Always rendered (never conditional JSX) so hydration never
              // has to reconcile a subtree the server didn't render -- see
              // `jobExpanded`'s declaration above for why. `hidden` is a
              // plain DOM attribute, so this is a text/attribute-level
              // mismatch at worst, not a DOM-shape one.
            }
            <div className="authPanel jobPanel" hidden={!jobExpanded}>
                <div className="authPanelLabel">
                  <Briefcase size={13} aria-hidden="true" />
                  <span>Job &amp; Compliance</span>
                </div>
                <div className="engagementPanel">
                  <label className="wide">
                    <span>Existing job</span>
                    <Select
                      ariaLabel="Existing job"
                      value={engagementId}
                      onChange={(id) => {
                        setEngagementId(id);
                        const picked = existingEngagements.find((eng) => eng.id === id);
                        if (picked) {
                          setCustomerName(picked.customerName);
                          setEngagementName(picked.engagementName);
                          setScopeHostsText(picked.scopeHosts.join(", "));
                          if (picked.authorizedBy) setAuthorizedBy(picked.authorizedBy);
                        }
                      }}
                      options={[
                        { value: "", label: "New job" },
                        ...existingEngagements.map((eng) => ({
                          value: eng.id,
                          label: `${eng.customerName} — ${eng.engagementName} (${eng.scanCount} scan${
                            eng.scanCount === 1 ? "" : "s"
                          })`
                        }))
                      ]}
                    />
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
          <RiskMetric score={riskSnapshot.score} label={riskSnapshot.label} level={riskSnapshot.level} />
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

        <section className={`standardPanel ${standardChecklist.decision}`} aria-label="Assessment standard gate">
          <div className="standardGateSummary">
            <span>Assessment Standard</span>
            <strong>{standardChecklist.standard.label}</strong>
            <p>{standardChecklist.standard.summary}</p>
          </div>
          <div className="standardGateDecision">
            <span>Gate</span>
            <strong>{standardChecklist.decisionLabel}</strong>
            <em>{standardChecklist.passed}/{standardChecklist.total} checks met</em>
          </div>
          <div className="standardChecklist">
            {standardChecklist.checks.map((check) => (
              <div className={check.status} key={check.id} title={check.detail}>
                <span>{check.status}</span>
                <strong>{check.label}</strong>
              </div>
            ))}
          </div>
          {standardChecklist.standard.evidenceControls?.length ? (
            <div className="standardEvidenceMap">
              <span>Evidence Map</span>
              {standardChecklist.standard.evidenceControls.map((control) => (
                <strong key={control.id}>{control.id} {control.label}</strong>
              ))}
            </div>
          ) : null}
        </section>

        <section className="riskPanel" aria-label="Risk intelligence">
          <div className={`riskSummaryCard ${riskToneClass(riskSnapshot.level)}`}>
            <span>Risk Snapshot</span>
            <strong>{riskSnapshot.label}</strong>
            <p>{riskSnapshot.summary}</p>
          </div>
          <div className="riskMiniGrid">
            <div>
              <span>Evidence Ready</span>
              <strong>{riskSnapshot.evidenceReady}/{reportFindings.length || 0}</strong>
            </div>
            <div>
              <span>Affected URLs</span>
              <strong>{riskSnapshot.affectedUrls}</strong>
            </div>
          </div>
          <div className="priorityList">
            <span>Top Priorities</span>
            {riskSnapshot.topFindings.length > 0 ? (
              riskSnapshot.topFindings.slice(0, 3).map((finding) => (
                <button
                  key={`${finding.id}-${finding.url}-${finding.parameter ?? "none"}`}
                  onClick={() => {
                    const index = visibleFindings.findIndex((item) =>
                      item.id === finding.id &&
                      item.url === finding.url &&
                      (item.parameter ?? "none") === (finding.parameter ?? "none")
                    );
                    if (index >= 0) setSelectedFindingKey(findingKey(visibleFindings[index], index));
                  }}
                  type="button"
                >
                  <SeverityBadge severity={finding.severity} />
                  <strong>{finding.title}</strong>
                </button>
              ))
            ) : (
              <em>No priorities yet</em>
            )}
          </div>
          <div className="nextActionList">
            <span>Next Actions</span>
            {riskSnapshot.nextActions.map((action) => (
              <strong key={action}>{action}</strong>
            ))}
          </div>
        </section>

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

              {status === "running" || status === "canceling" ? (
                // Findings stream in via 1s polling while a scan is active,
                // so rendering the live-growing table here made the whole
                // page height jump every poll tick for the entire scan
                // duration -- jarring, not just a cosmetic nit. Show one
                // stable state (the EmptyState "Scanning" block, fixed
                // min-height) for the whole run instead, and reveal the
                // real table in one clean transition once it settles.
                <EmptyState
                  activeChecks={report.options.activeChecks}
                  engine={report.options.engine ?? "rulescan"}
                  hasReport={reportFindings.length > 0}
                  maxPages={report.options.maxPages}
                  pagesCrawled={reportPages.length}
                  status={status}
                />
              ) : (
                <>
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
                    <EmptyState
                      activeChecks={report.options.activeChecks}
                      engine={report.options.engine ?? "rulescan"}
                      hasReport={reportFindings.length > 0}
                      maxPages={report.options.maxPages}
                      pagesCrawled={reportPages.length}
                      status={status}
                    />
                  )}

                  <Pagination
                    page={findingsPage}
                    totalPages={findingsTotalPages}
                    total={visibleFindings.length}
                    pageSize={FINDINGS_PAGE_SIZE}
                    onChange={setFindingsPage}
                  />
                </>
              )}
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
                    <span className="validationTag">{validationLabel(selectedFinding)}</span>
                  </div>
                  <h3>{selectedFinding.title}</h3>
                  {impactFor(selectedFinding.id) && (
                    <p className="findingImpact">{impactFor(selectedFinding.id)}</p>
                  )}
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
                    <div className="historyRisk">
                      <RiskBadge
                        critical={scan.criticalCount}
                        high={scan.highCount}
                        medium={scan.mediumCount}
                        low={scan.lowCount}
                        total={scan.findingCount}
                      />
                      <div className="historyCounts">
                        <span className="highCount">{scan.criticalCount + scan.highCount}</span>
                        <span className="mediumCount">{scan.mediumCount}</span>
                        <span className="lowCount">{scan.lowCount}</span>
                      </div>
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

function profileOptionLabel(profile: CredentialProfileSummary) {
  const parts: string[] = [];
  if (profile.loginUsername) parts.push(`login as ${profile.loginUsername}`);
  if (profile.secondaryLoginUsername) parts.push(`+ ${profile.secondaryLoginUsername}`);
  if (profile.headerNames.length > 0) parts.push(profile.headerNames.join(", "));
  const status = profile.lastValidationOk === true ? " ✓" : profile.lastValidationOk === false ? " ✗" : "";
  return `${profile.name}${status}${parts.length ? ` (${parts.join(" ")})` : ""}`;
}

function hasConfiguredAuthMaterial(input: {
  customHeadersText: string;
  loginFlowEnabled: boolean;
  loginUrl: string;
  loginUsername: string;
  loginPassword: string;
}) {
  if (Object.keys(parseCustomHeaders(input.customHeadersText)).length > 0) return true;
  if (!input.loginFlowEnabled) return false;
  return Boolean(input.loginUrl.trim() && input.loginUsername.trim() && input.loginPassword);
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

function externalSourceToSummary(source: ExternalEvidenceSource): ExternalEvidenceSummary {
  return {
    id: source.id,
    toolName: source.toolName,
    fileName: source.fileName ?? "n/a",
    submittedFindingCount: source.submittedFindingCount,
    insertedFindingCount: source.insertedFindingCount,
    warningCount: source.warningCount,
    importedAt: source.createdAt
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
  // zap/nmap/nikto always run active, authorized-required scans server-side
  // regardless of the activeChecks checkbox (see enqueue_scan's forcing
  // logic) -- the plan preview must reflect that or it misleads the user
  // into thinking an unchecked box means a passive nmap/nikto scan.
  const engineForcesActive = engine === "zap" || engine === "nmap" || engine === "nikto";
  const effectiveActive = activeChecks || engineForcesActive;
  const workload = engine === "zap"
    ? "ZAP spider/ascan"
    : engine === "nmap"
      ? "Nmap port scan"
      : engine === "nikto"
        ? "Nikto web scan"
        : activeChecks
          ? activeRuleLabel
          : "Passive rules";

  return [
    { label: "Surface", value: `${maxPages} URL cap` },
    { label: "Engine", value: formatEngineName(engine) },
    { label: "Mode", value: effectiveActive ? "Active" : "Passive", tone: effectiveActive ? "warn" : undefined },
    { label: "Workload", value: workload, tone: effectiveActive ? "warn" : undefined },
    { label: "Scope", value: authorized ? "Authorized" : "Passive only", tone: effectiveActive && !authorized ? "warn" : undefined }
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
  } else if (engine === "nmap") {
    stats.push({ label: "Workload", value: "Nmap port scan", tone: "warn" });
  } else if (engine === "nikto") {
    stats.push({ label: "Workload", value: "Nikto web scan", tone: "warn" });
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
  if (value === "zap") return "ZAP";
  if (value === "nmap") return "Nmap";
  if (value === "nikto") return "Nikto";
  return "Chaos";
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

/* ─── Sub-components ─── */

function Metric({ title, value, severity }: { title: string; value: number; severity: Severity }) {
  return (
    <div className={`metricCard ${severity}`}>
      <span>{title}</span>
      <strong>{value}</strong>
    </div>
  );
}

function RiskMetric({ score, label, level }: { score: number; label: string; level: RiskLevel }) {
  return (
    <div className={`metricCard riskMetric ${riskToneClass(level)}`}>
      <span>Risk Score</span>
      <strong>{score}</strong>
      <em>{label}</em>
    </div>
  );
}

function RiskBadge({
  critical,
  high,
  medium,
  low,
  total
}: {
  critical: number;
  high: number;
  medium: number;
  low: number;
  total: number;
}) {
  const risk = riskFromCounts({
    criticalCount: critical,
    highCount: high,
    mediumCount: medium,
    lowCount: low,
    findingCount: total
  });
  return <span className={`riskBadge ${riskToneClass(risk.level)}`}>{risk.label}</span>;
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
          <div><dt>Priority guidance</dt><dd>{remediationPriority(finding)}</dd></div>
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
      <div><dt>Validation</dt><dd>{validationLabel(finding)}</dd></div>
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

function EmptyState({
  status,
  hasReport,
  activeChecks,
  engine,
  pagesCrawled,
  maxPages
}: {
  status: ScanState;
  hasReport: boolean;
  activeChecks: boolean;
  engine: string;
  pagesCrawled: number;
  maxPages: number;
}) {
  if (status === "running" || status === "canceling") {
    return (
      <div className="emptyState">
        <div className="emptyStateIcon">
          <Loader2 size={24} className="spin" aria-hidden="true" />
        </div>
        <strong>Scanning</strong>
        <em>Findings appear only when a rule captures evidence on a reachable page.</em>
      </div>
    );
  }
  if (status === "canceled") {
    return (
      <div className="emptyState muted">
        <div className="emptyStateIcon">
          <Square size={20} aria-hidden="true" />
        </div>
        <strong>Scan canceled</strong>
        <em>Partial crawl data may still be available in the context panel.</em>
      </div>
    );
  }
  if (status === "done") {
    if (hasReport) {
      return (
        <div className="emptyState muted">
          <div className="emptyStateIcon">
            <Search size={22} aria-hidden="true" />
          </div>
          <strong>No matching findings</strong>
          <span>Adjust the search, severity filter, or sort order to bring findings back into view.</span>
        </div>
      );
    }

    const scanMode = engine === "zap"
      ? "ZAP spider/ascan"
      : engine === "nmap"
        ? "Nmap port scan"
        : engine === "nikto"
          ? "Nikto web scan"
          : activeChecks
            ? "Chaos active checks"
            : "Chaos passive checks";
    const nextStep = activeChecks || engine !== "rulescan"
      ? "Review crawl coverage, authentication, and scope; automated scans only report evidence they can reach."
      : "For deeper coverage, select Deep DAST, confirm authorization, and add auth material when the target requires login.";
    return (
      <div className="emptyState success">
        <div className="emptyStateIcon">
          <CheckCircle2 size={24} aria-hidden="true" />
        </div>
        <strong>No findings recorded</strong>
        <span>{scanMode} completed across {pagesCrawled}/{maxPages} URL slots without matching enabled rules.</span>
        <em>{nextStep}</em>
      </div>
    );
  }
  return (
    <div className="emptyState">
      <div className="emptyStateIcon">
        <Clock3 size={24} aria-hidden="true" />
      </div>
      <strong>Ready to scan</strong>
      <em>Enter a target and run Chaos or ZAP. External reports can be imported after a scan exists.</em>
    </div>
  );
}

