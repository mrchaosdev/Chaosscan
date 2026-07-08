import { EXTERNAL_TOOL_CATALOG } from "@/lib/external-tools";
import type { ScanFinding, Severity } from "@/lib/types";

export type ExternalEvidenceImport = {
  id: string;
  toolId: string;
  toolName: string;
  fileName: string;
  importedAt: string;
  findingCount: number;
  warnings: string[];
  findings: ScanFinding[];
};

type ParsedItem = {
  id: string;
  title: string;
  severity: Severity;
  confidence?: string;
  url: string;
  location: string;
  evidence: string;
  remediation?: string;
  references?: string[];
};

const MAX_IMPORTED_FINDINGS = 250;
const STRUCTURED_IMPORT_TOOL_IDS = new Set(["nmap", "nikto", "nessus", "openvas", "burp_suite"]);

export function supportedImportTools() {
  return EXTERNAL_TOOL_CATALOG.filter((tool) => STRUCTURED_IMPORT_TOOL_IDS.has(tool.id));
}

export function parseExternalEvidence(toolId: string, fileName: string, raw: string): ExternalEvidenceImport {
  const tool = EXTERNAL_TOOL_CATALOG.find((item) => item.id === toolId);
  const toolName = tool?.name ?? toolId;
  const warnings: string[] = [];

  const parsed = (() => {
    try {
      if (toolId === "nmap") return parseNmapXml(raw, warnings);
      if (toolId === "nikto") return parseNikto(raw, warnings);
      if (toolId === "nessus") return parseNessusXml(raw, warnings);
      if (toolId === "openvas") return parseOpenVasXml(raw, warnings);
      if (toolId === "burp_suite") return parseBurp(raw, warnings);
      return parseManualEvidence(raw, toolName, warnings);
    } catch (error) {
      warnings.push(error instanceof Error ? error.message : "Could not parse external evidence");
      return parseManualEvidence(raw, toolName, warnings);
    }
  })();

  if (parsed.length > MAX_IMPORTED_FINDINGS) {
    warnings.push(`Imported findings capped at ${MAX_IMPORTED_FINDINGS} from ${parsed.length} parsed records.`);
  }

  const importedAt = new Date().toISOString();
  const findings = parsed.slice(0, MAX_IMPORTED_FINDINGS).map((item, index) =>
    toFinding(toolId, toolName, fileName, importedAt, item, index)
  );

  if (findings.length === 0) {
    warnings.push("No structured findings found. Add manual evidence lines like: high | Title | https://target | Evidence.");
  }

  return {
    id: `${toolId}-${Date.now()}-${Math.random().toString(16).slice(2)}`,
    toolId,
    toolName,
    fileName,
    importedAt,
    findingCount: findings.length,
    warnings,
    findings
  };
}

function parseNmapXml(raw: string, warnings: string[]): ParsedItem[] {
  const xml = parseXml(raw, warnings);
  if (!xml) return parseManualEvidence(raw, "Nmap", warnings);

  const items: ParsedItem[] = [];
  xml.querySelectorAll("host").forEach((host) => {
    const status = host.querySelector("status")?.getAttribute("state");
    if (status && status !== "up") return;
    const address = host.querySelector("address")?.getAttribute("addr") ?? "unknown-host";
    host.querySelectorAll("ports > port").forEach((port) => {
      const state = port.querySelector("state")?.getAttribute("state");
      if (state !== "open") return;
      const portId = port.getAttribute("portid") ?? "unknown";
      const protocol = port.getAttribute("protocol") ?? "tcp";
      const service = port.querySelector("service");
      const serviceName = service?.getAttribute("name") ?? "unknown";
      const product = [service?.getAttribute("product"), service?.getAttribute("version"), service?.getAttribute("extrainfo")]
        .filter(Boolean)
        .join(" ");
      const severity = severityForOpenPort(portId, serviceName);
      items.push({
        id: `NMAP-OPEN-${protocol}-${portId}`,
        title: `Open service: ${serviceName} on ${protocol}/${portId}`,
        severity,
        confidence: "medium",
        url: serviceUrl(address, protocol, portId, serviceName),
        location: `${address}:${portId}/${protocol}`,
        evidence: [`State: open`, `Service: ${serviceName}`, product ? `Product: ${product}` : ""].filter(Boolean).join("\n"),
        remediation: "Confirm the service is business-required, patched, access-controlled, and documented in the approved exposure inventory.",
        references: ["https://nmap.org/book/man.html"]
      });
    });
  });
  return items;
}

function parseNikto(raw: string, warnings: string[]): ParsedItem[] {
  const trimmed = raw.trim();
  if (trimmed.startsWith("{") || trimmed.startsWith("[")) {
    try {
      return parseJsonLike(raw, "Nikto", warnings);
    } catch {
      warnings.push("Nikto JSON parsing failed; falling back to text parser.");
    }
  }

  const items: ParsedItem[] = [];
  let target = "";
  for (const line of raw.split(/\r?\n/)) {
    const clean = line.trim();
    if (!clean) continue;
    if (/^\+ Target Host:/i.test(clean) || /^\+ Target IP:/i.test(clean)) {
      target = clean.split(":").slice(1).join(":").trim();
      continue;
    }
    if (!clean.startsWith("+")) continue;
    if (/^\+ (Server|Start Time|End Time|Target Port|Target Host|Target IP|SSL Info):/i.test(clean)) continue;
    const body = clean.replace(/^\+\s*/, "");
    const pathMatch = body.match(/^(\/\S*)\s*:\s*(.+)$/);
    const title = pathMatch ? `Nikto: ${pathMatch[1]}` : "Nikto web server finding";
    const evidence = pathMatch ? pathMatch[2] : body;
    items.push({
      id: "NIKTO-FINDING",
      title,
      severity: severityFromText(evidence),
      confidence: "medium",
      url: target ? `http://${target}${pathMatch?.[1] ?? ""}` : pathMatch?.[1] ?? "external://nikto",
      location: pathMatch?.[1] ?? "web server",
      evidence,
      remediation: "Review the Nikto finding, remove default/exposed files, harden web server configuration, and patch affected software.",
      references: ["https://cirt.net/Nikto2"]
    });
  }
  return items;
}

function parseNessusXml(raw: string, warnings: string[]): ParsedItem[] {
  const xml = parseXml(raw, warnings);
  if (!xml) return parseManualEvidence(raw, "Nessus", warnings);

  const items: ParsedItem[] = [];
  xml.querySelectorAll("ReportHost").forEach((host) => {
    const hostName = host.getAttribute("name") ?? "unknown-host";
    host.querySelectorAll("ReportItem").forEach((item) => {
      const severityNumber = Number(item.getAttribute("severity") ?? "0");
      const severity = nessusSeverity(severityNumber);
      if (severity === "info") return;
      const port = item.getAttribute("port") ?? "0";
      const protocol = item.getAttribute("protocol") ?? "tcp";
      const pluginName = item.getAttribute("pluginName") ?? text(item, "plugin_name") ?? "Nessus finding";
      const pluginId = item.getAttribute("pluginID") ?? "unknown";
      const output = text(item, "plugin_output") || text(item, "description") || text(item, "synopsis") || pluginName;
      items.push({
        id: `NESSUS-${pluginId}`,
        title: pluginName,
        severity,
        confidence: "high",
        url: serviceUrl(hostName, protocol, port, item.getAttribute("svc_name") ?? ""),
        location: `${hostName}:${port}/${protocol}`,
        evidence: output,
        remediation: text(item, "solution") || "Review the Nessus finding and remediate according to vendor guidance.",
        references: refsFromText(text(item, "see_also") ?? "")
      });
    });
  });
  return items;
}

function parseOpenVasXml(raw: string, warnings: string[]): ParsedItem[] {
  const xml = parseXml(raw, warnings);
  if (!xml) return parseManualEvidence(raw, "OpenVAS", warnings);

  const items: ParsedItem[] = [];
  xml.querySelectorAll("result").forEach((result) => {
    const threat = directText(result, "threat") || text(result, "threat") || "Log";
    const severity = openVasSeverity(threat, directText(result, "severity") || text(result, "severity"));
    if (severity === "info") return;
    const host = directText(result, "host") || text(result, "host") || "unknown-host";
    const port = directText(result, "port") || text(result, "port") || "general";
    const name = directText(result, "name") || text(result, "name") || "OpenVAS finding";
    const description = directText(result, "description") || text(result, "description") || name;
    const solution = directText(result, "solution") || text(result, "solution") || "Review the OpenVAS result and remediate according to vendor guidance.";
    items.push({
      id: `OPENVAS-${slug(name)}`,
      title: name,
      severity,
      confidence: "medium",
      url: port === "general" ? `host://${host}` : `host://${host}/${port}`,
      location: `${host} ${port}`,
      evidence: description,
      remediation: solution,
      references: openVasRefs(result)
    });
  });
  return items;
}

function parseBurp(raw: string, warnings: string[]): ParsedItem[] {
  const trimmed = raw.trim();
  if (trimmed.startsWith("{") || trimmed.startsWith("[")) return parseJsonLike(raw, "Burp Suite", warnings);

  const xml = parseXml(raw, warnings);
  if (!xml) return parseManualEvidence(raw, "Burp Suite", warnings);

  const items: ParsedItem[] = [];
  xml.querySelectorAll("issue").forEach((issue) => {
    const name = text(issue, "name") || "Burp Suite finding";
    const host = text(issue, "host") || "external://burp";
    const path = text(issue, "path") || "";
    const severity = burpSeverity(text(issue, "severity"));
    const confidence = text(issue, "confidence") || "medium";
    const evidence = [text(issue, "issueBackground"), text(issue, "issueDetail"), text(issue, "requestresponse")]
      .filter(Boolean)
      .join("\n\n") || name;
    items.push({
      id: `BURP-${slug(name)}`,
      title: name,
      severity,
      confidence,
      url: `${host}${path}`,
      location: path || host,
      evidence,
      remediation: text(issue, "remediationBackground") || text(issue, "remediationDetail") || "Review and remediate the Burp Suite finding.",
      references: refsFromText(text(issue, "references") ?? "")
    });
  });
  return items;
}

function parseJsonLike(raw: string, toolName: string, warnings: string[]): ParsedItem[] {
  const parsed = JSON.parse(raw) as unknown;
  const records = flattenJsonRecords(parsed).slice(0, MAX_IMPORTED_FINDINGS);
  if (records.length === 0) warnings.push(`${toolName} JSON did not contain recognizable records.`);
  return records.map((record) => {
    const title = stringField(record, ["title", "name", "pluginName", "issueName", "description"]) || `${toolName} finding`;
    const url = stringField(record, ["url", "uri", "host", "target", "ip"]) || `external://${slug(toolName)}`;
    const evidence = stringField(record, ["evidence", "plugin_output", "output", "detail", "description", "issueDetail"]) || JSON.stringify(record).slice(0, 2000);
    return {
      id: `${slug(toolName).toUpperCase()}-${slug(title)}`,
      title,
      severity: severityFromText(stringField(record, ["severity", "risk", "risk_factor", "threat"]) || evidence),
      confidence: stringField(record, ["confidence"]) || "medium",
      url,
      location: stringField(record, ["path", "port", "location", "host"]) || url,
      evidence,
      remediation: stringField(record, ["remediation", "solution", "fix"]) || `Review the ${toolName} finding and remediate according to tool guidance.`,
      references: refsFromText(stringField(record, ["references", "see_also", "ref"]) || "")
    };
  });
}

function parseManualEvidence(raw: string, toolName: string, warnings: string[]): ParsedItem[] {
  const lines = raw.split(/\r?\n/).map((line) => line.trim()).filter(Boolean);
  const parsed = lines
    .filter((line) => !line.startsWith("#"))
    .map((line): ParsedItem | null => {
      const parts = line.split("|").map((part) => part.trim());
      if (parts.length < 3) return null;
      const [severityRaw, title, url, evidence = title, remediation = `Review the ${toolName} evidence and remediate as appropriate.`] = parts;
      return {
        id: `${slug(toolName).toUpperCase()}-MANUAL`,
        title: `${toolName}: ${title}`,
        severity: severityFromText(severityRaw),
        confidence: "manual",
        url: url || `external://${slug(toolName)}`,
        location: url || toolName,
        evidence,
        remediation,
        references: []
      };
    })
    .filter((item): item is ParsedItem => item !== null);

  if (parsed.length === 0 && raw.trim().length > 0) {
    warnings.push("Manual parser expects lines in this format: severity | title | target/url | evidence | remediation.");
  }
  return parsed;
}

function toFinding(
  toolId: string,
  toolName: string,
  fileName: string,
  importedAt: string,
  item: ParsedItem,
  index: number
): ScanFinding {
  return {
    id: `EXT-${item.id}`,
    instanceId: `external-${toolId}-${importedAt}-${index}`,
    title: item.title,
    severity: item.severity,
    confidence: item.confidence ?? "medium",
    url: item.url,
    parameter: null,
    location: item.location,
    evidence: `[${toolName} import: ${fileName}]\n${item.evidence}`,
    remediation: item.remediation ?? `Review the ${toolName} evidence and remediate according to tool guidance.`,
    references: item.references ?? [],
    workflowStatus: "new",
    evidenceRequest: null,
    evidenceResponse: null
  };
}

function parseXml(raw: string, warnings: string[]) {
  if (typeof DOMParser === "undefined") {
    warnings.push("XML parsing is only available in the browser.");
    return null;
  }
  const xml = new DOMParser().parseFromString(raw, "application/xml");
  if (xml.querySelector("parsererror")) {
    warnings.push("Input is not valid XML.");
    return null;
  }
  return xml;
}

function text(parent: Element | Document, tag: string) {
  return parent.querySelector(tag)?.textContent?.trim() || "";
}

function directText(parent: Element, tag: string) {
  for (const child of Array.from(parent.children)) {
    if (child.tagName.toLowerCase() === tag.toLowerCase()) return child.textContent?.trim() || "";
  }
  return "";
}

function serviceUrl(host: string, protocol: string, port: string, service: string) {
  const lower = service.toLowerCase();
  if (lower.includes("https") || port === "443" || port === "8443") return `https://${host}:${port}`;
  if (lower.includes("http") || port === "80" || port === "8080") return `http://${host}:${port}`;
  return `${protocol}://${host}:${port}`;
}

function severityForOpenPort(port: string, service: string): Severity {
  const risky = new Set(["21", "23", "445", "1433", "1521", "3306", "3389", "5432", "5900", "6379", "9200", "27017"]);
  const administrative = new Set(["22", "25", "110", "139", "389", "636", "8080", "8443"]);
  if (risky.has(port)) return "medium";
  if (administrative.has(port) || /ftp|telnet|smb|rdp|database|redis|mongo|elastic/i.test(service)) return "low";
  return "info";
}

function nessusSeverity(value: number): Severity {
  if (value >= 4) return "critical";
  if (value === 3) return "high";
  if (value === 2) return "medium";
  if (value === 1) return "low";
  return "info";
}

function openVasSeverity(threat: string, severityScore?: string): Severity {
  const score = Number(severityScore ?? "0");
  if (score >= 9) return "critical";
  if (score >= 7) return "high";
  if (score >= 4) return "medium";
  const lower = threat.toLowerCase();
  if (lower.includes("high")) return "high";
  if (lower.includes("medium")) return "medium";
  if (lower.includes("low")) return "low";
  return "info";
}

function burpSeverity(value?: string): Severity {
  const lower = (value ?? "").toLowerCase();
  if (lower.includes("critical")) return "critical";
  if (lower.includes("high")) return "high";
  if (lower.includes("medium")) return "medium";
  if (lower.includes("low")) return "low";
  return "info";
}

function severityFromText(value: string): Severity {
  const lower = value.toLowerCase();
  if (lower.includes("critical")) return "critical";
  if (lower.includes("high") || lower.includes("sql injection") || lower.includes("remote code")) return "high";
  if (lower.includes("medium") || lower.includes("xss") || lower.includes("default credential")) return "medium";
  if (lower.includes("low")) return "low";
  return "info";
}

function refsFromText(value: string) {
  return value
    .split(/[\s,]+/)
    .map((part) => part.trim())
    .filter((part) => /^https?:\/\//i.test(part))
    .slice(0, 8);
}

function openVasRefs(result: Element) {
  return Array.from(result.querySelectorAll("ref"))
    .map((ref) => ref.getAttribute("id") || ref.textContent?.trim() || "")
    .filter(Boolean)
    .slice(0, 8);
}

function flattenJsonRecords(value: unknown): Record<string, unknown>[] {
  if (Array.isArray(value)) return value.flatMap(flattenJsonRecords);
  if (!value || typeof value !== "object") return [];
  const record = value as Record<string, unknown>;
  const keys = Object.keys(record).map((key) => key.toLowerCase());
  const looksLikeFinding = keys.some((key) => ["title", "name", "severity", "risk", "host", "url", "description"].includes(key));
  const nested = Object.values(record).flatMap(flattenJsonRecords);
  return looksLikeFinding ? [record, ...nested] : nested;
}

function stringField(record: Record<string, unknown>, names: string[]) {
  for (const name of names) {
    const value = record[name] ?? record[Object.keys(record).find((key) => key.toLowerCase() === name.toLowerCase()) ?? ""];
    if (typeof value === "string" && value.trim()) return value.trim();
    if (typeof value === "number") return String(value);
  }
  return "";
}

function slug(value: string) {
  return value.toLowerCase().replace(/[^a-z0-9]+/g, "-").replace(/^-|-$/g, "").slice(0, 80) || "item";
}
