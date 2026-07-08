import type { AssessmentStandardId } from "@/lib/standards";

export type ToolAutomationLevel =
  | "connector_candidate"
  | "manual_evidence"
  | "restricted_manual";

export type ToolRiskLevel = "low" | "medium" | "high" | "critical";

export type ExternalTool = {
  id: string;
  name: string;
  group: string;
  summary: string;
  automation: ToolAutomationLevel;
  risk: ToolRiskLevel;
  evidence: string[];
  standards: AssessmentStandardId[];
  controlHints: string[];
  guardrail: string;
};

export const EXTERNAL_TOOL_CATALOG: ExternalTool[] = [
  {
    id: "nikto",
    name: "Nikto",
    group: "Web Server Scanner",
    summary: "Web server checks for known risky files, default paths, headers, versions, and misconfiguration.",
    automation: "connector_candidate",
    risk: "medium",
    evidence: ["web server misconfiguration", "default files", "security header gaps", "risky versions"],
    standards: ["baseline_hygiene", "client_acceptance", "iso27001_evidence", "owasp_dast", "deep_dast", "release_gate"],
    controlHints: ["A.8.8", "A.8.9", "A.8.29"],
    guardrail: "Run only against authorized web targets and rate-limit noisy checks."
  },
  {
    id: "metasploit",
    name: "Metasploit Framework",
    group: "Exploitation",
    summary: "Exploit validation framework for controlled proof-of-exploit work.",
    automation: "restricted_manual",
    risk: "critical",
    evidence: ["confirmed exploitability", "exploit preconditions", "compensating control validation"],
    standards: ["client_acceptance", "iso27001_evidence", "release_gate"],
    controlHints: ["A.8.8", "A.8.29"],
    guardrail: "Do not automate from the web UI. Require explicit written authorization, isolated runner, and manual operator control."
  },
  {
    id: "recon_ng",
    name: "Recon-ng",
    group: "OSINT / Recon",
    summary: "OSINT collection for domains, contacts, subdomains, and public exposure.",
    automation: "manual_evidence",
    risk: "low",
    evidence: ["asset discovery", "public exposure", "domain inventory", "subdomain inventory"],
    standards: ["baseline_hygiene", "client_acceptance", "iso27001_evidence"],
    controlHints: ["A.5.9", "A.8.8", "A.8.29"],
    guardrail: "Use for public information discovery; avoid collecting personal data beyond agreed scope."
  },
  {
    id: "nmap",
    name: "Nmap",
    group: "Network Recon",
    summary: "Port, service, version, OS fingerprint, and NSE-based network discovery.",
    automation: "connector_candidate",
    risk: "medium",
    evidence: ["open ports", "service versions", "network exposure", "NSE findings"],
    standards: ["baseline_hygiene", "client_acceptance", "iso27001_evidence", "deep_dast", "release_gate"],
    controlHints: ["A.8.8", "A.8.9", "A.8.20", "A.8.29"],
    guardrail: "Require in-scope hosts and conservative timing by default."
  },
  {
    id: "nessus",
    name: "Nessus",
    group: "Vulnerability Scanner",
    summary: "Commercial vulnerability scanner commonly used for enterprise infrastructure evidence.",
    automation: "connector_candidate",
    risk: "medium",
    evidence: ["CVE findings", "patch gaps", "configuration issues", "severity trend"],
    standards: ["client_acceptance", "iso27001_evidence", "deep_dast", "release_gate"],
    controlHints: ["A.8.8", "A.8.9", "A.8.29"],
    guardrail: "Prefer API import or report upload; align scan policy with customer maintenance windows."
  },
  {
    id: "burp_suite",
    name: "Burp Suite",
    group: "Web Security Testing",
    summary: "Manual and automated web testing proxy for request review, repeater, fuzzing, and scanner evidence.",
    automation: "manual_evidence",
    risk: "medium",
    evidence: ["manual proof", "request/response evidence", "authenticated workflow testing", "web vulnerability findings"],
    standards: ["client_acceptance", "iso27001_evidence", "owasp_dast", "deep_dast", "authenticated_workflow", "release_gate"],
    controlHints: ["A.8.8", "A.8.26", "A.8.28", "A.8.29"],
    guardrail: "Keep manual operator control; redact cookies, tokens, and customer data before sharing reports."
  },
  {
    id: "openvas",
    name: "OpenVAS / Greenbone",
    group: "Vulnerability Scanner",
    summary: "Open-source vulnerability scanning for network and system exposure.",
    automation: "connector_candidate",
    risk: "medium",
    evidence: ["CVE findings", "network vulnerability inventory", "configuration issues"],
    standards: ["client_acceptance", "iso27001_evidence", "deep_dast", "release_gate"],
    controlHints: ["A.8.8", "A.8.9", "A.8.29"],
    guardrail: "Prefer authenticated internal scans only when the customer approves credentials and schedule."
  },
  {
    id: "sqlmap",
    name: "SQLMap",
    group: "SQL Injection",
    summary: "SQL injection validation tool for authorized application testing.",
    automation: "restricted_manual",
    risk: "high",
    evidence: ["confirmed SQL injection", "affected parameter", "database error/proof signal"],
    standards: ["client_acceptance", "iso27001_evidence", "owasp_dast", "release_gate"],
    controlHints: ["A.8.8", "A.8.26", "A.8.28", "A.8.29"],
    guardrail: "Manual evidence only. Disable destructive options and require written approval."
  },
  {
    id: "john",
    name: "John the Ripper",
    group: "Password Cracking",
    summary: "Offline password hash strength testing.",
    automation: "restricted_manual",
    risk: "high",
    evidence: ["password policy weakness", "hash strength evidence", "credential hygiene risk"],
    standards: ["iso27001_evidence"],
    controlHints: ["A.5.17", "A.8.5", "A.8.8"],
    guardrail: "Use only on hashes explicitly provided for password audit; never collect hashes from systems through Chaos."
  },
  {
    id: "hydra",
    name: "THC Hydra",
    group: "Brute Force",
    summary: "Credential attack simulation across common network and web login services.",
    automation: "restricted_manual",
    risk: "critical",
    evidence: ["account lockout validation", "password policy weakness", "exposed login service risk"],
    standards: ["iso27001_evidence"],
    controlHints: ["A.5.17", "A.8.5", "A.8.20"],
    guardrail: "Do not integrate automated brute forcing. Require explicit scope, rate limits, lockout plan, and customer monitoring."
  },
  {
    id: "angry_ip",
    name: "Angry IP Scanner",
    group: "Network Discovery",
    summary: "Fast host discovery and basic port visibility across IP ranges.",
    automation: "manual_evidence",
    risk: "low",
    evidence: ["live host inventory", "basic exposed services", "network discovery baseline"],
    standards: ["baseline_hygiene", "client_acceptance", "iso27001_evidence"],
    controlHints: ["A.5.9", "A.8.20", "A.8.29"],
    guardrail: "Use only on approved internal ranges."
  },
  {
    id: "netscan",
    name: "NetScan",
    group: "Network Scanner",
    summary: "LAN device, share, host, and service discovery.",
    automation: "manual_evidence",
    risk: "low",
    evidence: ["LAN asset discovery", "shared resource exposure", "service inventory"],
    standards: ["baseline_hygiene", "client_acceptance", "iso27001_evidence"],
    controlHints: ["A.5.9", "A.8.9", "A.8.20"],
    guardrail: "Use only inside customer-approved network segments."
  },
  {
    id: "hping3",
    name: "Hping3",
    group: "Packet Crafting",
    summary: "Custom TCP/UDP/ICMP packet testing for network and firewall validation.",
    automation: "restricted_manual",
    risk: "high",
    evidence: ["firewall behavior", "packet filtering evidence", "network control validation"],
    standards: ["iso27001_evidence"],
    controlHints: ["A.8.20", "A.8.21", "A.8.29"],
    guardrail: "Manual lab use only. Avoid traffic generation against production without a written test window."
  },
  {
    id: "wireshark",
    name: "Wireshark",
    group: "Packet Analyzer",
    summary: "Packet capture and protocol analysis for validation and incident-style evidence.",
    automation: "manual_evidence",
    risk: "medium",
    evidence: ["packet capture", "cleartext protocol evidence", "TLS/session validation", "network troubleshooting proof"],
    standards: ["client_acceptance", "iso27001_evidence", "authenticated_workflow"],
    controlHints: ["A.8.20", "A.8.24", "A.8.29"],
    guardrail: "Capture only approved traffic; redact credentials, tokens, and personal data before report export."
  }
];

export function toolEvidenceForStandard(standardId: AssessmentStandardId): ExternalTool[] {
  return EXTERNAL_TOOL_CATALOG.filter((tool) => tool.standards.includes(standardId));
}

export function automationLabel(value: ToolAutomationLevel) {
  if (value === "connector_candidate") return "Connector candidate";
  if (value === "restricted_manual") return "Restricted manual";
  return "Manual evidence";
}

export function riskLabel(value: ToolRiskLevel) {
  const labels: Record<ToolRiskLevel, string> = {
    low: "Low",
    medium: "Medium",
    high: "High",
    critical: "Critical"
  };
  return labels[value];
}
