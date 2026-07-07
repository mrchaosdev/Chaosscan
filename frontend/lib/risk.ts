import type { ScanFinding, ScannedPage } from "@/lib/types";

export type RiskLevel = "clean" | "low" | "medium" | "high" | "critical";

export type RiskSnapshot = {
  score: number;
  level: RiskLevel;
  label: string;
  summary: string;
  counts: Record<"critical" | "high" | "medium" | "low" | "info", number>;
  affectedUrls: number;
  evidenceReady: number;
  topFindings: ScanFinding[];
  nextActions: string[];
};

const SEVERITY_WEIGHT: Record<string, number> = {
  critical: 28,
  high: 16,
  medium: 7,
  low: 2,
  info: 1
};

const SEVERITY_ORDER: Record<string, number> = {
  critical: 5,
  high: 4,
  medium: 3,
  low: 2,
  info: 1
};

export function buildRiskSnapshot(findings: ScanFinding[], pages: ScannedPage[] = []): RiskSnapshot {
  const counts = countSeverities(findings);
  const affectedUrls = new Set(findings.map((finding) => finding.url).filter(Boolean)).size;
  const evidenceReady = findings.filter(hasStrongEvidence).length;
  const score = riskScore(counts, affectedUrls, pages.length);
  const level = riskLevelFromScore(score, counts);
  const topFindings = [...findings]
    .sort((a, b) => {
      const sev = (SEVERITY_ORDER[b.severity.toLowerCase()] ?? 0) - (SEVERITY_ORDER[a.severity.toLowerCase()] ?? 0);
      if (sev !== 0) return sev;
      return validationRank(b) - validationRank(a);
    })
    .slice(0, 5);

  return {
    score,
    level,
    label: riskLabel(level),
    summary: riskSummary(level, counts, affectedUrls, evidenceReady),
    counts,
    affectedUrls,
    evidenceReady,
    topFindings,
    nextActions: buildNextActions(level, counts, evidenceReady, findings.length)
  };
}

export function riskFromCounts(input: {
  criticalCount?: number;
  highCount?: number;
  mediumCount?: number;
  lowCount?: number;
  findingCount?: number;
}): Pick<RiskSnapshot, "score" | "level" | "label"> {
  const info = Math.max(
    0,
    (input.findingCount ?? 0) -
      (input.criticalCount ?? 0) -
      (input.highCount ?? 0) -
      (input.mediumCount ?? 0) -
      (input.lowCount ?? 0)
  );
  const counts = {
    critical: input.criticalCount ?? 0,
    high: input.highCount ?? 0,
    medium: input.mediumCount ?? 0,
    low: input.lowCount ?? 0,
    info
  };
  const score = riskScore(counts, 0, 0);
  const level = riskLevelFromScore(score, counts);
  return { score, level, label: riskLabel(level) };
}

export function validationLabel(finding: ScanFinding): string {
  if (finding.evidenceRequest && finding.evidenceResponse) return "Request/response captured";
  if (finding.evidenceResponse) return "Response evidence captured";
  if (finding.evidenceRequest) return "Request evidence captured";
  if (finding.confidence?.toLowerCase() === "high") return "High-confidence heuristic";
  return "Needs analyst validation";
}

export function remediationPriority(finding: ScanFinding): string {
  const severity = finding.severity.toLowerCase();
  if (severity === "critical") return "Patch or mitigate immediately, then retest before closing.";
  if (severity === "high") return "Prioritize in the next remediation sprint and validate exploitability.";
  if (severity === "medium") return "Queue for planned hardening, especially on authenticated or sensitive paths.";
  if (severity === "low") return "Batch with routine hygiene work unless it protects a sensitive workflow.";
  return "Track as informational context for future reviews.";
}

export function riskToneClass(level: RiskLevel): string {
  return `risk-${level}`;
}

function countSeverities(findings: ScanFinding[]) {
  return findings.reduce(
    (acc, finding) => {
      const key = finding.severity.toLowerCase();
      if (key === "critical" || key === "high" || key === "medium" || key === "low" || key === "info") {
        acc[key] += 1;
      }
      return acc;
    },
    { critical: 0, high: 0, medium: 0, low: 0, info: 0 }
  );
}

function riskScore(
  counts: Record<"critical" | "high" | "medium" | "low" | "info", number>,
  affectedUrls: number,
  pagesSeen: number
) {
  const base = Object.entries(counts).reduce((sum, [severity, count]) => {
    return sum + (SEVERITY_WEIGHT[severity] ?? 0) * count;
  }, 0);
  const spread = affectedUrls > 2 ? Math.min(10, Math.ceil(affectedUrls / 3)) : 0;
  const crawlCoverage = pagesSeen > 0 && counts.critical + counts.high + counts.medium > 0 ? 2 : 0;
  return Math.min(100, Math.round(base + spread + crawlCoverage));
}

function riskLevelFromScore(
  score: number,
  counts: Record<"critical" | "high" | "medium" | "low" | "info", number>
): RiskLevel {
  if (counts.critical > 0 || score >= 75) return "critical";
  if (counts.high > 0 || score >= 45) return "high";
  if (counts.medium > 0 || score >= 20) return "medium";
  if (counts.low > 0 || counts.info > 0 || score > 0) return "low";
  return "clean";
}

function riskLabel(level: RiskLevel) {
  const labels: Record<RiskLevel, string> = {
    clean: "Clean",
    low: "Low",
    medium: "Medium",
    high: "High",
    critical: "Critical"
  };
  return labels[level];
}

function riskSummary(
  level: RiskLevel,
  counts: Record<"critical" | "high" | "medium" | "low" | "info", number>,
  affectedUrls: number,
  evidenceReady: number
) {
  if (level === "clean") return "No findings were recorded for this scan.";
  const severe = counts.critical + counts.high;
  if (severe > 0) {
    return `${severe} critical/high finding${severe === 1 ? "" : "s"} should be validated first across ${affectedUrls || 1} affected URL${affectedUrls === 1 ? "" : "s"}.`;
  }
  if (counts.medium > 0) {
    return `${counts.medium} medium finding${counts.medium === 1 ? "" : "s"} need planned remediation and owner review.`;
  }
  return `${evidenceReady} finding${evidenceReady === 1 ? "" : "s"} include captured evidence for analyst triage.`;
}

function buildNextActions(
  level: RiskLevel,
  counts: Record<"critical" | "high" | "medium" | "low" | "info", number>,
  evidenceReady: number,
  total: number
) {
  if (level === "clean") {
    return ["Save the report as a baseline", "Schedule a repeat scan after the next deployment", "Run active checks only with explicit authorization"];
  }

  const actions = [];
  if (counts.critical + counts.high > 0) actions.push("Validate critical/high findings with captured evidence");
  if (evidenceReady < total) actions.push("Collect manual proof for findings without request/response evidence");
  if (counts.medium > 0) actions.push("Assign medium findings to an owner and remediation window");
  actions.push("Retest fixed findings and mark workflow status before final reporting");
  return actions.slice(0, 4);
}

function hasStrongEvidence(finding: ScanFinding) {
  return Boolean(finding.evidenceRequest || finding.evidenceResponse || finding.evidence?.trim());
}

function validationRank(finding: ScanFinding) {
  if (finding.evidenceRequest && finding.evidenceResponse) return 4;
  if (finding.evidenceRequest || finding.evidenceResponse) return 3;
  if (finding.confidence?.toLowerCase() === "high") return 2;
  return 1;
}
