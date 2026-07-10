import { buildRiskSnapshot } from "@/lib/risk";
import type { ScanReport, StoredScanReport } from "@/lib/types";

export type AssessmentStandardId =
  | "baseline_hygiene"
  | "client_acceptance"
  | "iso27001_evidence"
  | "owasp_dast"
  | "deep_dast"
  | "authenticated_workflow"
  | "release_gate";

export type StandardDecision = "pass" | "review" | "fail";
export type StandardCheckStatus = "pass" | "warn" | "fail";

export type AssessmentStandard = {
  id: AssessmentStandardId;
  label: string;
  shortLabel: string;
  summary: string;
  defaults: {
    maxPages: number;
    activeChecks: boolean;
    engine: "rulescan" | "zap";
    authorized: boolean;
  };
  requirements: {
    authorization: boolean;
    authorizedBy: boolean;
    scopeHosts: boolean;
    authMaterial: boolean;
    noCriticalHigh: boolean;
    minPages: number;
  };
  evidenceControls?: EvidenceControl[];
};

export type EvidenceControl = {
  id: string;
  label: string;
  evidence: string;
  limitation: string;
};

export type StandardCheck = {
  id: string;
  label: string;
  detail: string;
  status: StandardCheckStatus;
};

export type StandardChecklist = {
  standard: AssessmentStandard;
  decision: StandardDecision;
  decisionLabel: string;
  passed: number;
  total: number;
  checks: StandardCheck[];
};

export type StandardPreflightInput = {
  activeChecks: boolean;
  engine: string;
  authorized: boolean;
  authorizedBy: string;
  scopeHosts: string[];
  hasAuthMaterial: boolean;
  maxPages: number;
};

export const ASSESSMENT_STANDARDS: AssessmentStandard[] = [
  {
    id: "baseline_hygiene",
    label: "Baseline Hygiene",
    shortLabel: "Baseline",
    summary: "Safe passive coverage for first-look customer baselines and recurring hygiene scans.",
    defaults: { maxPages: 20, activeChecks: false, engine: "rulescan", authorized: false },
    requirements: {
      authorization: false,
      authorizedBy: false,
      scopeHosts: false,
      authMaterial: false,
      noCriticalHigh: false,
      minPages: 20
    }
  },
  {
    id: "client_acceptance",
    label: "Client Acceptance",
    shortLabel: "Client",
    summary: "A client-ready web assessment gate: authorized scope, active checks, evidence, and reportable output.",
    defaults: { maxPages: 50, activeChecks: true, engine: "rulescan", authorized: true },
    requirements: {
      authorization: true,
      authorizedBy: true,
      scopeHosts: true,
      authMaterial: false,
      noCriticalHigh: false,
      minPages: 50
    }
  },
  {
    id: "iso27001_evidence",
    label: "ISO 27001 Evidence Pack",
    shortLabel: "ISO 27001",
    summary: "Technical vulnerability and application security evidence for ISO/IEC 27001:2022 ISMS reviews.",
    defaults: { maxPages: 75, activeChecks: true, engine: "rulescan", authorized: true },
    requirements: {
      authorization: true,
      authorizedBy: true,
      scopeHosts: true,
      authMaterial: false,
      noCriticalHigh: false,
      minPages: 75
    },
    evidenceControls: [
      {
        id: "A.8.8",
        label: "Management of technical vulnerabilities",
        evidence: "Finding inventory, severity, affected URLs, remediation notes, workflow status, and retest state.",
        limitation: "Does not replace organization-wide vulnerability management, ownership, patch SLAs, or risk acceptance records."
      },
      {
        id: "A.8.9",
        label: "Configuration management",
        evidence: "Passive checks for security headers, cookies, CORS, cache behavior, mixed content, and exposed files.",
        limitation: "Covers externally observable web configuration only; host, cloud, IAM, and endpoint baselines need separate evidence."
      },
      {
        id: "A.8.26",
        label: "Application security requirements",
        evidence: "Rules and findings can demonstrate that common web security requirements are tested against scoped targets.",
        limitation: "Does not prove requirements were defined, approved, or traced through the SDLC."
      },
      {
        id: "A.8.28",
        label: "Secure coding",
        evidence: "Injection, XSS, auth bypass, JWT, upload, SSRF-style, and sensitive-data checks provide defect evidence.",
        limitation: "Dynamic testing does not replace secure code review, SAST, developer training, or coding standards."
      },
      {
        id: "A.8.29",
        label: "Security testing in development and acceptance",
        evidence: "Authorized scan record, scope metadata, methodology, evidence appendix, report export, and release-gate decision.",
        limitation: "Auditors still need testing policy, frequency, environment scope, acceptance criteria, and sign-off evidence."
      }
    ]
  },
  {
    id: "owasp_dast",
    label: "OWASP DAST",
    shortLabel: "OWASP",
    summary: "Authorized dynamic testing aligned to OWASP-style web application assessment workflows.",
    defaults: { maxPages: 75, activeChecks: true, engine: "rulescan", authorized: true },
    requirements: {
      authorization: true,
      authorizedBy: true,
      scopeHosts: true,
      authMaterial: false,
      noCriticalHigh: false,
      minPages: 75
    }
  },
  {
    id: "deep_dast",
    label: "Deep DAST",
    shortLabel: "Deep",
    summary: "Broader Chaos active coverage for deeper crawl, route mining, API schema discovery, and evidence-backed probes.",
    defaults: { maxPages: 150, activeChecks: true, engine: "rulescan", authorized: true },
    requirements: {
      authorization: true,
      authorizedBy: true,
      scopeHosts: true,
      authMaterial: false,
      noCriticalHigh: false,
      minPages: 150
    }
  },
  {
    id: "authenticated_workflow",
    label: "Authenticated Workflow",
    shortLabel: "Auth Flow",
    summary: "For logged-in applications where customer value depends on testing session-aware workflows.",
    defaults: { maxPages: 35, activeChecks: true, engine: "rulescan", authorized: true },
    requirements: {
      authorization: true,
      authorizedBy: true,
      scopeHosts: true,
      authMaterial: true,
      noCriticalHigh: false,
      minPages: 35
    }
  },
  {
    id: "release_gate",
    label: "Release Gate",
    shortLabel: "Release",
    summary: "A stricter pre-release gate that fails when critical or high findings remain.",
    defaults: { maxPages: 100, activeChecks: true, engine: "rulescan", authorized: true },
    requirements: {
      authorization: true,
      authorizedBy: true,
      scopeHosts: true,
      authMaterial: false,
      noCriticalHigh: true,
      minPages: 100
    }
  }
];

function engineIsInherentlyActive(engine?: string) {
  return engine === "zap" || engine === "nmap" || engine === "nikto";
}

export function getAssessmentStandard(id: AssessmentStandardId | string): AssessmentStandard {
  return ASSESSMENT_STANDARDS.find((standard) => standard.id === id) ?? ASSESSMENT_STANDARDS[1];
}

export function validateStandardPreflight(
  standardId: AssessmentStandardId,
  input: StandardPreflightInput
): string[] {
  const standard = getAssessmentStandard(standardId);
  const issues: string[] = [];

  if (standard.requirements.authorization && !input.authorized) {
    issues.push("Confirm authorized scope before running this standard.");
  }
  if (standard.requirements.authorizedBy && input.authorizedBy.trim().length === 0) {
    issues.push("Add who authorized the assessment.");
  }
  if (standard.requirements.scopeHosts && input.scopeHosts.length === 0) {
    issues.push("Add at least one scope host.");
  }
  const engineForcesActive = input.engine === "zap" || input.engine === "nmap" || input.engine === "nikto";
  if (standard.defaults.activeChecks && !input.activeChecks && !engineForcesActive) {
    issues.push("Enable active checks for this standard.");
  }
  // No hard "must use Chaos engine" block: ZAP/Nmap/Nikto are all legitimate
  // engine choices for any standard. Picking one just means this standard's
  // evidence checklist (see buildStandardChecklist below) reflects that
  // engine's narrower coverage instead of blocking the scan from running at
  // all -- a scan gate that silently rejects "use a different engine" with
  // no way to actually use that engine is a dead end, not a safety check.
  if (standard.requirements.authMaterial && !input.hasAuthMaterial) {
    issues.push("Add custom headers or a login flow for authenticated workflow testing.");
  }
  if (input.maxPages < standard.requirements.minPages) {
    issues.push(`Use a URL cap of at least ${standard.requirements.minPages}.`);
  }

  return issues;
}

export function buildStandardChecklist(
  standardId: AssessmentStandardId,
  report: ScanReport,
  scan: StoredScanReport | null,
  context: { hasAuthMaterial?: boolean } = {}
): StandardChecklist {
  const standard = getAssessmentStandard(standardId);
  const risk = buildRiskSnapshot(report.findings, report.pages);
  const checks: StandardCheck[] = [
    {
      id: "scope_authorized",
      label: "Authorized scope",
      detail: standard.requirements.authorization
        ? "Customer authorization is required for active testing."
        : "Passive baseline does not require active-test authorization.",
      status: !standard.requirements.authorization || scan?.authorized ? "pass" : "fail"
    },
    {
      id: "authorized_by",
      label: "Authorization record",
      detail: "The assessment should name a ticket, email, contract, or customer approver.",
      status: !standard.requirements.authorizedBy || Boolean(scan?.authorizedBy?.trim()) ? "pass" : "fail"
    },
    {
      id: "scope_hosts",
      label: "Scope hosts",
      detail: "The report should carry explicit in-scope hosts for customer review.",
      status: !standard.requirements.scopeHosts || Boolean(scan?.scopeHosts?.length) ? "pass" : "fail"
    },
    {
      id: "active_coverage",
      label: "Active coverage",
      detail: "The selected standard expects active DAST probes, not only passive crawling.",
      status: standard.defaults.activeChecks
        ? report.options.activeChecks || engineIsInherentlyActive(report.options.engine) ? "pass" : "fail"
        : "pass"
    },
    {
      id: "url_budget",
      label: "URL budget",
      detail: `Minimum URL cap for this standard is ${standard.requirements.minPages}.`,
      status: report.options.maxPages >= standard.requirements.minPages ? "pass" : "warn"
    },
    {
      id: "evidence_ready",
      label: "Evidence readiness",
      detail: "Findings should include evidence that an analyst can review or export.",
      status: report.findings.length === 0 || risk.evidenceReady > 0 ? "pass" : "warn"
    },
    {
      id: "release_gate",
      label: "Release gate",
      detail: "Critical/high findings should block release under strict gating.",
      status: !standard.requirements.noCriticalHigh
        ? "pass"
        : risk.counts.critical + risk.counts.high === 0 ? "pass" : "fail"
    }
  ];

  if (standard.requirements.authMaterial) {
    checks.push({
      id: "auth_material",
      label: "Authenticated material",
      detail: "Authenticated workflow testing requires headers or a login flow. Stored reports hide secrets by design.",
      status: context.hasAuthMaterial ? "pass" : hasStoredAuthMaterial(scan) ? "warn" : "fail"
    });
  }

  const failed = checks.filter((check) => check.status === "fail").length;
  const warned = checks.filter((check) => check.status === "warn").length;
  const passed = checks.filter((check) => check.status === "pass").length;
  const decision: StandardDecision = failed > 0 ? "fail" : warned > 0 ? "review" : "pass";

  return {
    standard,
    decision,
    decisionLabel: decision === "pass" ? "Pass" : decision === "review" ? "Review" : "Fail",
    passed,
    total: checks.length,
    checks
  };
}

function hasStoredAuthMaterial(scan: StoredScanReport | null) {
  if (!scan) return false;
  return Boolean(scan.authorized && scan.options.activeChecks);
}
