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
  Square,
  Trash2,
  Upload
} from "lucide-react";
import { FormEvent, useCallback, useEffect, useMemo, useState } from "react";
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
import {
  automationLabel,
  riskLabel as externalToolRiskLabel,
  toolEvidenceForStandard
} from "@/lib/external-tools";
import {
  parseExternalEvidence,
  supportedImportTools,
  type ExternalEvidenceImport
} from "@/lib/evidence-import";
import { cvssLabel, cweFor, owaspFor } from "@/lib/taxonomy";
import type {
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

type ExternalEvidenceSummary = {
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
  const [externalToolId, setExternalToolId] = useState("nmap");
  const [externalImports, setExternalImports] = useState<ExternalEvidenceImport[]>([]);
  const [externalImportMessage, setExternalImportMessage] = useState("");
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
  const hasAuthMaterial = useMemo(
    () => hasConfiguredAuthMaterial({
      customHeadersText,
      loginFlowEnabled,
      loginUrl,
      loginUsername,
      loginPassword
    }),
    [customHeadersText, loginFlowEnabled, loginPassword, loginUrl, loginUsername]
  );
  const standardChecklist = useMemo(
    () => buildStandardChecklist(assessmentStandard, report, currentScan, { hasAuthMaterial }),
    [assessmentStandard, currentScan, hasAuthMaterial, report]
  );
  const externalToolEvidence = useMemo(
    () => toolEvidenceForStandard(assessmentStandard),
    [assessmentStandard]
  );
  const importToolOptions = useMemo(() => supportedImportTools(), []);
  const externalEvidenceSummaries = useMemo(
    () => currentScan?.id
      ? (currentScan.externalEvidenceSources ?? []).map(externalSourceToSummary)
      : externalImports.map(externalImportToSummary),
    [currentScan, externalImports]
  );
  const externalImportFindingCount = useMemo(
    () => externalEvidenceSummaries.reduce((sum, item) => sum + item.insertedFindingCount, 0),
    [externalEvidenceSummaries]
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

    const standardIssues = validateStandardPreflight(assessmentStandard, {
      activeChecks,
      engine: scanEngine,
      authorized,
      authorizedBy,
      scopeHosts: parseScopeHosts(scopeHostsText),
      hasAuthMaterial: Object.keys(customHeaders).length > 0 || Boolean(login),
      maxPages
    });
    if (standardIssues.length > 0) {
      setStatus("error");
      setMessage(`Standard gate: ${standardIssues[0]}`);
      return;
    }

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
    setExternalImports([]);
    setExternalImportMessage("");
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
    setExternalImports([]);
    setExternalImportMessage("");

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

  async function importExternalEvidence(event: React.ChangeEvent<HTMLInputElement>) {
    const file = event.currentTarget.files?.[0];
    event.currentTarget.value = "";
    if (!file) return;

    try {
      const raw = await file.text();
      const parsed = parseExternalEvidence(externalToolId, file.name, raw);
      setExternalImports((previous) => [parsed, ...previous]);
      setExternalImportMessage(
        parsed.findingCount > 0
          ? `Imported ${parsed.findingCount} finding${parsed.findingCount === 1 ? "" : "s"} from ${parsed.toolName}`
          : `No findings imported from ${parsed.toolName}`
      );

      if (parsed.findingCount > 0) {
        if (currentScan?.id) {
          const response = await fetch(`/api/scans/${currentScan.id}/external-findings`, {
            method: "POST",
            headers: { "content-type": "application/json" },
            body: JSON.stringify({
              toolId: parsed.toolId,
              toolName: parsed.toolName,
              fileName: parsed.fileName,
              warnings: parsed.warnings,
              findings: parsed.findings
            })
          });
          const payload = (await response.json()) as StoredScanReport & { error?: string };
          if (!response.ok) throw new Error(payload.error ?? "Could not persist imported evidence");
          setCurrentScan(payload);
          setReport(storedToReport(payload));
          const latestSource = payload.externalEvidenceSources?.[0];
          const insertedCount = latestSource?.insertedFindingCount ?? parsed.findingCount;
          setExternalImportMessage(
            `Persisted ${insertedCount}/${parsed.findingCount} imported finding${parsed.findingCount === 1 ? "" : "s"} from ${parsed.toolName}`
          );
        } else {
          const now = new Date().toISOString();
          setReport((previous) => ({
            ...previous,
            target: previous.target || target || `external://${parsed.toolId}`,
            startedAt: previous.startedAt || now,
            finishedAt: previous.finishedAt || now,
            findings: [...previous.findings, ...parsed.findings]
          }));
          setStatus((previous) => previous === "idle" ? "done" : previous);
        }
        setFindingsPage(1);
      }
    } catch (error) {
      setExternalImportMessage(error instanceof Error ? error.message : "Could not import external evidence");
    }
  }

  function clearExternalEvidence() {
    setExternalImports([]);
    setExternalImportMessage("");
    if (currentScan?.id) return;
    setReport((previous) => ({
      ...previous,
      findings: previous.findings.filter((finding) => !finding.instanceId?.startsWith("external-"))
    }));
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
                  { value: "zap", label: "ZAP" }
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
              </div>
            )}

            {jobExpanded && (
              <div className="authPanel jobPanel">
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
            )}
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

        <section className="toolEvidencePanel" aria-label="External tool evidence catalog">
          <div className="toolEvidenceIntro">
            <span>External Evidence Sources</span>
            <strong>{externalToolEvidence.length} tools mapped</strong>
            <p>Use these as import/manual evidence sources for the selected standard. Restricted tools stay operator-controlled.</p>
            <p className="toolEvidenceDisclaimer">
              Tool names are shown for interoperability only (e.g. import format support) - they are trademarks of
              their respective owners, and Chaos is not affiliated with or endorsed by them.
            </p>
          </div>
          <div className="toolEvidenceGrid">
            {externalToolEvidence.slice(0, 8).map((tool) => (
              <div className={`toolEvidenceCard risk-${tool.risk}`} key={tool.id} title={tool.guardrail}>
                <span>{tool.group}</span>
                <strong>{tool.name}</strong>
                <em>{automationLabel(tool.automation)} · {externalToolRiskLabel(tool.risk)} risk</em>
              </div>
            ))}
          </div>
          <div className="externalImportBox">
            <div className="externalImportHead">
              <div>
                <span>Import Evidence</span>
                <strong>{externalImportFindingCount} imported findings</strong>
              </div>
              {externalImports.length > 0 && (
                <button
                  className="iconButton"
                  onClick={clearExternalEvidence}
                  title={currentScan?.id ? "Clear import summary" : "Clear imported evidence"}
                  type="button"
                >
                  <Trash2 size={16} aria-hidden="true" />
                </button>
              )}
            </div>
            <div className="externalImportControls">
              <label>
                <span>Tool</span>
                <select value={externalToolId} onChange={(event) => setExternalToolId(event.target.value)}>
                  {importToolOptions.map((tool) => (
                    <option key={tool.id} value={tool.id}>{tool.name}</option>
                  ))}
                </select>
              </label>
              <label className="importFileButton">
                <Upload size={15} aria-hidden="true" />
                <span>Upload Report</span>
                <input
                  accept=".xml,.nessus,.json,.txt,.csv,.log"
                  onChange={(event) => void importExternalEvidence(event)}
                  type="file"
                />
              </label>
            </div>
            {externalImportMessage && <div className="externalImportMessage">{externalImportMessage}</div>}
            {externalImports[0]?.warnings.length ? (
              <div className="externalImportWarning">{externalImports[0].warnings[0]}</div>
            ) : null}
            {externalEvidenceSummaries.length > 0 && (
              <div className="externalImportList">
                {externalEvidenceSummaries.slice(0, 4).map((item) => (
                  <span key={item.id}>
                    {item.toolName}: {item.insertedFindingCount}/{item.submittedFindingCount} from {item.fileName}
                    {item.warningCount > 0 ? ` (${item.warningCount} warning${item.warningCount === 1 ? "" : "s"})` : ""}
                  </span>
                ))}
              </div>
            )}
          </div>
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
                    <span className="validationTag">{validationLabel(selectedFinding)}</span>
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

function externalImportToSummary(item: ExternalEvidenceImport): ExternalEvidenceSummary {
  return {
    id: item.id,
    toolName: item.toolName,
    fileName: item.fileName,
    submittedFindingCount: item.findingCount,
    insertedFindingCount: item.findingCount,
    warningCount: item.warnings.length,
    importedAt: item.importedAt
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
  opts: {
    autoPrint?: boolean;
    standardId?: AssessmentStandardId;
    hasAuthMaterial?: boolean;
    externalEvidenceSources?: ExternalEvidenceSummary[];
  } = {}
) {
  const order = ["critical", "high", "medium", "low", "info"] as const;
  const counts = order.reduce<Record<string, number>>((acc, s) => {
    acc[s] = report.findings.filter((f) => f.severity === s).length;
    return acc;
  }, {});
  const total = report.findings.length;
  const riskSnapshot = buildRiskSnapshot(report.findings, report.pages);
  const riskColors: Record<RiskLevel, string> = {
    clean: "#15803d",
    low: "#15803d",
    medium: "#b45309",
    high: "#c2410c",
    critical: "#b42318"
  };
  const riskLabel = riskSnapshot.level === "clean" ? "CLEAN" : riskSnapshot.label.toUpperCase();
  const riskColor = riskColors[riskSnapshot.level];
  const standardChecklist = buildStandardChecklist(
    opts.standardId ?? "client_acceptance",
    report,
    scan,
    { hasAuthMaterial: opts.hasAuthMaterial }
  );
  const externalTools = toolEvidenceForStandard(standardChecklist.standard.id);
  const importedEvidence = opts.externalEvidenceSources ?? [];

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

  const externalToolsSection = externalTools.length ? `
      <div class="section">
        <div class="h">External Evidence Sources</div>
        <p class="toolMapDisclaimer">Tool names are shown for interoperability only (e.g. import format support) -
          they are trademarks of their respective owners, and Chaos is not affiliated with or endorsed by them.</p>
        <div class="toolMap">
          ${externalTools.map((tool) => `
            <div class="toolMapCard">
              <span class="toolGroup">${escapeHtml(tool.group)}</span>
              <strong>${escapeHtml(tool.name)}</strong>
              <em>${escapeHtml(automationLabel(tool.automation))} | ${escapeHtml(externalToolRiskLabel(tool.risk))} risk</em>
              <p>${escapeHtml(tool.summary)}</p>
              <p><strong>Evidence:</strong> ${escapeHtml(tool.evidence.join(", "))}</p>
              <p><strong>Guardrail:</strong> ${escapeHtml(tool.guardrail)}</p>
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
      .standardDecision strong { color: ${standardChecklist.decision === "pass" ? "#15803d" : standardChecklist.decision === "review" ? "#b45309" : "#b42318"}; text-transform: uppercase; }
      .standardReportChecks { display: grid; grid-template-columns: repeat(2, minmax(0, 1fr)); gap: 0; }
      .standardReportChecks div { border-top: 1px solid #e6ebf1; padding: 11px 14px; }
      .standardReportChecks div:nth-child(odd) { border-right: 1px solid #e6ebf1; }
      .standardReportChecks span { display: inline-block; min-width: 42px; margin-right: 8px; border-radius: 999px; padding: 2px 7px; font-size: 10px; font-weight: 800; text-transform: uppercase; text-align: center; }
      .standardReportChecks .pass span { background: #e9f9ef; color: #15803d; }
      .standardReportChecks .warn span { background: #fdf6e3; color: #b45309; }
      .standardReportChecks .fail span { background: #fdecec; color: #b42318; }
      .standardReportChecks strong { font-size: 12.5px; }
      .controlMap { display: grid; gap: 12px; }
      .controlMapCard { border: 1px solid #e6ebf1; border-radius: 10px; padding: 14px 16px; page-break-inside: avoid; }
      .controlMapCard .controlId { display: inline-block; min-width: 54px; margin-right: 8px; border-radius: 999px; background: #e8effd; color: #1d4ed8; padding: 3px 8px; font-size: 11px; font-weight: 800; }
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
      ${externalToolsSection}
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
        <div style="text-align:right"><div style="color:#ccd6f6">${escapeHtml(host)}</div><div>${fmtDate(report.startedAt)}</div></div>
      </div>
    </div>
    ${autoPrint}
  </body>
</html>`;
}

function renderMarkdownReport(
  report: ScanReport,
  scan: StoredScanReport | null = null,
  standardId: AssessmentStandardId = "client_acceptance",
  hasAuthMaterial = false,
  externalEvidenceSources: ExternalEvidenceSummary[] = []
) {
  const riskSnapshot = buildRiskSnapshot(report.findings, report.pages);
  const standardChecklist = buildStandardChecklist(standardId, report, scan, { hasAuthMaterial });
  const externalTools = toolEvidenceForStandard(standardChecklist.standard.id);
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
    ...(externalTools.length
      ? [
          "## External Evidence Sources",
          "",
          "*Tool names are shown for interoperability only (e.g. import format support) - they are trademarks of " +
            "their respective owners, and Chaos is not affiliated with or endorsed by them.*",
          "",
          ...externalTools.flatMap((tool) => [
            `### ${tool.name}`,
            "",
            `- **Group:** ${tool.group}`,
            `- **Mode:** ${automationLabel(tool.automation)}`,
            `- **Risk:** ${externalToolRiskLabel(tool.risk)}`,
            `- **Evidence:** ${tool.evidence.join(", ")}`,
            `- **Guardrail:** ${tool.guardrail}`,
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
    lines.push(`- **Validation:** ${validationLabel(finding)}`);
    lines.push(`- **URL:** \`${finding.url}\``);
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
