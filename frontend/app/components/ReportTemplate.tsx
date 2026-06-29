import type { ScanFinding, ScanReport } from "@/lib/types";

const OWASP_MAP: Record<string, string> = {
  "SEC-HEADER-CSP": "A05",
  "SEC-HEADER-HSTS": "A02",
  "SEC-HEADER-NOSNIFF": "A05",
  "SEC-HEADER-XFRAME": "A05",
  "SEC-HEADER-REFERRER": "A05",
  "SEC-HEADER-PERMISSIONS": "A05",
  "COOKIE-FLAGS": "A07",
  "DIR-LISTING": "A05",
  "SECRET-PATTERN": "A02",
  "SECRET-AWS": "A02",
  "SECRET-JWT": "A02",
  "SECRET-GITHUB": "A02",
  "SECRET-PRIVKEY": "A02",
  "REFLECTED-MARKER": "A03",
  "OPEN-REDIRECT": "A01",
  "CORS-WILDCARD": "A05",
  "HTTPS-REDIRECT": "A02",
  "FORM-CSRF": "A01",
  "SQL-ERROR": "A03",
  "INFO-SERVER-HEADER": "A05",
  "INFO-XPOWEREDBY": "A05",
};

const SEVERITY_COLOR: Record<string, string> = {
  critical: "#c0392b",
  high: "#e67e22",
  medium: "#f39c12",
  low: "#27ae60",
  info: "#2980b9",
};

const SEVERITY_ORDER: Record<string, number> = {
  critical: 5,
  high: 4,
  medium: 3,
  low: 2,
  info: 1,
};

function riskLevel(findings: ScanFinding[]): { label: string; color: string } {
  if (findings.some((f) => f.severity === "critical")) return { label: "CRITICAL", color: "#c0392b" };
  if (findings.some((f) => f.severity === "high")) return { label: "HIGH", color: "#e67e22" };
  if (findings.some((f) => f.severity === "medium")) return { label: "MEDIUM", color: "#f39c12" };
  if (findings.some((f) => f.severity === "low")) return { label: "LOW", color: "#27ae60" };
  return { label: "CLEAN", color: "#27ae60" };
}

function severityCount(findings: ScanFinding[], sev: string) {
  return findings.filter((f) => f.severity === sev).length;
}

function scanDuration(startedAt: string, finishedAt: string): string {
  if (!startedAt || !finishedAt) return "—";
  const ms = new Date(finishedAt).getTime() - new Date(startedAt).getTime();
  if (ms < 0) return "—";
  if (ms < 1000) return `${ms}ms`;
  return `${(ms / 1000).toFixed(1)}s`;
}

interface Props {
  report: ScanReport;
  clientName?: string;
}

const MONTHS = ["Jan","Feb","Mar","Apr","May","Jun","Jul","Aug","Sep","Oct","Nov","Dec"];

function formatReportDate(isoString?: string): string {
  const d = isoString ? new Date(isoString) : new Date(0);
  if (isNaN(d.getTime())) return "";
  const day = String(d.getUTCDate()).padStart(2, "0");
  return `${day} ${MONTHS[d.getUTCMonth()]} ${d.getUTCFullYear()}`;
}

export default function ReportTemplate({ report, clientName }: Props) {
  const { findings, pages, target, startedAt, finishedAt, options } = report;
  const sorted = [...findings].sort(
    (a, b) => (SEVERITY_ORDER[b.severity] ?? 0) - (SEVERITY_ORDER[a.severity] ?? 0)
  );
  const risk = riskLevel(findings);
  const date = formatReportDate(startedAt);
  const hostname = (() => { try { return new URL(target).hostname; } catch { return target; } })();

  return (
    <div id="rulescan-pdf-report" style={{ fontFamily: "Arial, Helvetica, sans-serif", color: "#1a1a2e", background: "#fff", maxWidth: 900, margin: "0 auto" }}>

      {/* Cover */}
      <div style={{ background: "linear-gradient(135deg,#1a1a2e 0%,#16213e 60%,#0f3460 100%)", color: "#fff", padding: "60px 48px 48px", minHeight: 220 }}>
        <div style={{ display: "flex", justifyContent: "space-between", alignItems: "flex-start" }}>
          <div>
            <div style={{ fontSize: 13, letterSpacing: 4, textTransform: "uppercase", color: "#8892b0", marginBottom: 8 }}>Security Assessment Report</div>
            <div style={{ fontSize: 32, fontWeight: 800, letterSpacing: -0.5 }}>RuleScan</div>
          </div>
          <div style={{ textAlign: "right", fontSize: 13, color: "#8892b0" }}>
            <div style={{ fontWeight: 700, color: "#ccd6f6", marginBottom: 4 }}>CONFIDENTIAL</div>
            <div>{date}</div>
          </div>
        </div>
        <div style={{ marginTop: 36, borderTop: "1px solid rgba(255,255,255,0.1)", paddingTop: 24 }}>
          <div style={{ fontSize: 13, color: "#8892b0", marginBottom: 6 }}>Target</div>
          <div style={{ fontSize: 20, fontWeight: 700, color: "#64ffda", wordBreak: "break-all" }}>{target}</div>
          {clientName && <div style={{ marginTop: 10, fontSize: 13, color: "#8892b0" }}>Client: <span style={{ color: "#ccd6f6" }}>{clientName}</span></div>}
        </div>
      </div>

      {/* Executive Summary */}
      <div style={{ padding: "36px 48px 24px" }}>
        <div style={{ fontSize: 11, letterSpacing: 3, textTransform: "uppercase", color: "#8892b0", marginBottom: 16 }}>Executive Summary</div>

        <div style={{ display: "flex", gap: 16, marginBottom: 24, flexWrap: "wrap" }}>
          {/* Risk badge */}
          <div style={{ background: risk.color, color: "#fff", borderRadius: 8, padding: "16px 24px", minWidth: 120, textAlign: "center" }}>
            <div style={{ fontSize: 11, letterSpacing: 2, textTransform: "uppercase", marginBottom: 4 }}>Risk Level</div>
            <div style={{ fontSize: 22, fontWeight: 800 }}>{risk.label}</div>
          </div>
          {/* Severity counts */}
          {(["critical","high","medium","low"] as const).map((sev) => {
            const count = severityCount(findings, sev);
            return (
              <div key={sev} style={{ border: `2px solid ${SEVERITY_COLOR[sev]}`, borderRadius: 8, padding: "16px 20px", minWidth: 80, textAlign: "center" }}>
                <div style={{ fontSize: 11, letterSpacing: 2, textTransform: "uppercase", color: SEVERITY_COLOR[sev], marginBottom: 4 }}>{sev}</div>
                <div style={{ fontSize: 26, fontWeight: 800, color: count > 0 ? SEVERITY_COLOR[sev] : "#ccc" }}>{count}</div>
              </div>
            );
          })}
        </div>

        {/* Stats row */}
        <div style={{ background: "#f8f9fa", borderRadius: 8, padding: "16px 24px", display: "flex", gap: 32, flexWrap: "wrap", marginBottom: 24 }}>
          <div><div style={{ fontSize: 11, color: "#8892b0", textTransform: "uppercase", letterSpacing: 1 }}>Pages Crawled</div><div style={{ fontSize: 18, fontWeight: 700 }}>{pages.length} / {options.maxPages}</div></div>
          <div><div style={{ fontSize: 11, color: "#8892b0", textTransform: "uppercase", letterSpacing: 1 }}>Total Findings</div><div style={{ fontSize: 18, fontWeight: 700 }}>{findings.length}</div></div>
          <div><div style={{ fontSize: 11, color: "#8892b0", textTransform: "uppercase", letterSpacing: 1 }}>Scan Type</div><div style={{ fontSize: 18, fontWeight: 700 }}>{options.activeChecks ? "Active + Passive" : "Passive"}</div></div>
          <div><div style={{ fontSize: 11, color: "#8892b0", textTransform: "uppercase", letterSpacing: 1 }}>Duration</div><div style={{ fontSize: 18, fontWeight: 700 }}>{scanDuration(startedAt, finishedAt)}</div></div>
        </div>

        {findings.length === 0 && (
          <div style={{ background: "#e8f8f5", border: "1px solid #27ae60", borderRadius: 8, padding: 20, color: "#1e8449", textAlign: "center" }}>
            No security issues were detected during this scan.
          </div>
        )}
      </div>

      {/* Findings */}
      {sorted.length > 0 && (
        <div style={{ padding: "0 48px 36px" }}>
          <div style={{ fontSize: 11, letterSpacing: 3, textTransform: "uppercase", color: "#8892b0", marginBottom: 16 }}>Findings Detail</div>
          {sorted.map((f, i) => (
            <div key={`${f.id}-${f.url}-${i}`} style={{ marginBottom: 20, border: "1px solid #e9ecef", borderRadius: 8, overflow: "hidden" }}>
              <div style={{ background: SEVERITY_COLOR[f.severity] ?? "#888", padding: "10px 20px", display: "flex", justifyContent: "space-between", alignItems: "center" }}>
                <div style={{ color: "#fff", fontWeight: 700, fontSize: 14 }}>
                  [{String(i + 1).padStart(2, "0")}] {f.title}
                </div>
                <div style={{ display: "flex", gap: 8, alignItems: "center" }}>
                  {OWASP_MAP[f.id] && (
                    <span style={{ background: "rgba(255,255,255,0.2)", color: "#fff", borderRadius: 4, padding: "2px 8px", fontSize: 11, fontWeight: 700 }}>
                      OWASP {OWASP_MAP[f.id]}
                    </span>
                  )}
                  <span style={{ background: "rgba(255,255,255,0.2)", color: "#fff", borderRadius: 4, padding: "2px 8px", fontSize: 11, textTransform: "uppercase", fontWeight: 700 }}>
                    {f.severity}
                  </span>
                </div>
              </div>
              <div style={{ padding: "16px 20px", display: "grid", gridTemplateColumns: "1fr 1fr", gap: "12px 24px" }}>
                <div>
                  <div style={{ fontSize: 10, textTransform: "uppercase", letterSpacing: 1, color: "#8892b0", marginBottom: 4 }}>URL</div>
                  <div style={{ fontSize: 12, wordBreak: "break-all", color: "#1a1a2e" }}>{f.url}</div>
                </div>
                <div>
                  <div style={{ fontSize: 10, textTransform: "uppercase", letterSpacing: 1, color: "#8892b0", marginBottom: 4 }}>Location</div>
                  <div style={{ fontSize: 12 }}>{f.location}{f.parameter ? ` → ${f.parameter}` : ""}</div>
                </div>
                <div style={{ gridColumn: "1 / -1" }}>
                  <div style={{ fontSize: 10, textTransform: "uppercase", letterSpacing: 1, color: "#8892b0", marginBottom: 4 }}>Evidence</div>
                  <div style={{ fontSize: 12, background: "#f8f9fa", padding: "8px 12px", borderRadius: 4, fontFamily: "monospace", wordBreak: "break-all" }}>{f.evidence}</div>
                </div>
                <div style={{ gridColumn: "1 / -1" }}>
                  <div style={{ fontSize: 10, textTransform: "uppercase", letterSpacing: 1, color: "#8892b0", marginBottom: 4 }}>Remediation</div>
                  <div style={{ fontSize: 12 }}>{f.remediation}</div>
                </div>
                {f.references.length > 0 && (
                  <div style={{ gridColumn: "1 / -1" }}>
                    <div style={{ fontSize: 10, textTransform: "uppercase", letterSpacing: 1, color: "#8892b0", marginBottom: 4 }}>References</div>
                    <div style={{ fontSize: 11, color: "#2980b9" }}>{f.references.join(" · ")}</div>
                  </div>
                )}
              </div>
            </div>
          ))}
        </div>
      )}

      {/* OWASP Coverage */}
      <div style={{ padding: "0 48px 36px" }}>
        <div style={{ fontSize: 11, letterSpacing: 3, textTransform: "uppercase", color: "#8892b0", marginBottom: 16 }}>OWASP Top 10 Coverage</div>
        <div style={{ display: "grid", gridTemplateColumns: "repeat(5,1fr)", gap: 8 }}>
          {(["A01","A02","A03","A04","A05","A06","A07","A08","A09","A10"] as const).map((cat) => {
            const labels: Record<string, string> = {
              A01: "Broken Access Control", A02: "Cryptographic Failures", A03: "Injection",
              A04: "Insecure Design", A05: "Security Misconfiguration", A06: "Vulnerable Components",
              A07: "Auth Failures", A08: "Data Integrity", A09: "Logging Failures", A10: "SSRF"
            };
            const covered = findings.some((f) => OWASP_MAP[f.id] === cat);
            return (
              <div key={cat} style={{ border: `1px solid ${covered ? "#e67e22" : "#e9ecef"}`, borderRadius: 6, padding: "10px 12px", background: covered ? "#fef9ef" : "#f8f9fa" }}>
                <div style={{ fontSize: 12, fontWeight: 700, color: covered ? "#e67e22" : "#aaa" }}>{cat}</div>
                <div style={{ fontSize: 10, color: "#666", marginTop: 2 }}>{labels[cat]}</div>
                <div style={{ fontSize: 10, marginTop: 4, fontWeight: 700, color: covered ? "#e67e22" : "#aaa" }}>{covered ? "⚠ Issues Found" : "✓ Not Detected"}</div>
              </div>
            );
          })}
        </div>
      </div>

      {/* Scanned Pages */}
      {pages.length > 0 && (
        <div style={{ padding: "0 48px 36px" }}>
          <div style={{ fontSize: 11, letterSpacing: 3, textTransform: "uppercase", color: "#8892b0", marginBottom: 12 }}>Pages Crawled ({pages.length})</div>
          <table style={{ width: "100%", borderCollapse: "collapse", fontSize: 12 }}>
            <thead>
              <tr style={{ background: "#f8f9fa" }}>
                {["URL","Status","Title","Links","Forms"].map((h) => (
                  <th key={h} style={{ textAlign: "left", padding: "8px 12px", fontSize: 10, textTransform: "uppercase", letterSpacing: 1, color: "#8892b0", borderBottom: "1px solid #e9ecef" }}>{h}</th>
                ))}
              </tr>
            </thead>
            <tbody>
              {pages.map((p, i) => (
                <tr key={i} style={{ borderBottom: "1px solid #f1f3f4" }}>
                  <td style={{ padding: "8px 12px", wordBreak: "break-all", maxWidth: 280, color: "#2980b9" }}>{p.url}</td>
                  <td style={{ padding: "8px 12px", fontWeight: 700, color: p.status >= 400 ? "#c0392b" : "#27ae60" }}>{p.status}</td>
                  <td style={{ padding: "8px 12px", maxWidth: 180, overflow: "hidden", textOverflow: "ellipsis", whiteSpace: "nowrap" }}>{p.title || "—"}</td>
                  <td style={{ padding: "8px 12px" }}>{p.links}</td>
                  <td style={{ padding: "8px 12px" }}>{p.forms}</td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      )}

      {/* Footer CTA */}
      <div style={{ background: "#1a1a2e", color: "#8892b0", padding: "24px 48px", display: "flex", justifyContent: "space-between", alignItems: "center" }}>
        <div>
          <div style={{ color: "#64ffda", fontWeight: 700, fontSize: 14, marginBottom: 4 }}>Want a comprehensive security audit?</div>
          <div style={{ fontSize: 12 }}>This report covers surface-level findings. Contact us for a full penetration test.</div>
        </div>
        <div style={{ fontSize: 11, textAlign: "right" }}>
          <div style={{ color: "#ccd6f6" }}>Generated by RuleScan</div>
          <div>{hostname} · {date}</div>
        </div>
      </div>
    </div>
  );
}
