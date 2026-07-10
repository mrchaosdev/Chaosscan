"use client";

import { ChevronDown, ChevronRight } from "lucide-react";
import { useEffect, useMemo, useState } from "react";
import { Pagination } from "@/components/Pagination";
import { NavRail } from "@/components/NavRail";
import { SeverityBadge } from "@/app/page";
import { impactFor } from "@/lib/taxonomy";
import type { Rule, RuleSet } from "@/lib/types";

type ModeFilter = "all" | "passive" | "active";

const PAGE_SIZE = 25;

const checkLabels: Record<string, string> = {
  missing_header:        "Checks that an HTTP response header is present",
  disclose_header:       "Detects if a response header leaks server/tech info",
  cors_wildcard:         "Detects Access-Control-Allow-Origin: * on sensitive endpoints",
  session_in_url:        "Detects session tokens or tokens exposed in the URL",
  cache_no_store_missing:"Checks that Cache-Control: no-store is set",
  html_comment:          "Scans HTML source for developer comments with sensitive info",
  missing_form_field:    "Checks that a form includes a required field (e.g. CSRF token)",
  mixed_content:         "Detects HTTP resources loaded on an HTTPS page",
  error_body_pattern:    "Looks for error/stack-trace patterns in the response body",
  secret_pattern:        "Scans the page for hardcoded API keys, tokens, or passwords",
  private_ip_exposure:   "Detects private IP addresses in response body or headers",
  directory_listing:     "Detects open directory listing pages",
  file_exposure:         "Probes for sensitive files (env, git, backups, config, etc.)",
  http_method_probe:     "Probes for dangerous HTTP methods (TRACE, CONNECT, etc.)",
  cors_origin_reflect:   "Checks if the server reflects an arbitrary Origin header",
  open_redirect_probe:   "Tests URL parameters for open redirect vulnerabilities",
  sql_error_probe:       "Injects a single quote and checks for SQL error signatures",
  reflected_xss_probe:   "Two-step probe: confirms reflection then checks if HTML special chars are unescaped",
  private_ip_disclosure: "Parses response body for valid private-range IPv4 addresses",
  path_traversal_probe:  "Injects path traversal sequences and checks response for /etc/passwd or win.ini content",
  ssrf_probe:            "Injects cloud metadata and localhost URLs into URL-like params and checks for reflected content",
  xxe_probe:             "POSTs XML payloads with external entity references to API/SOAP endpoints, checks for file leakage or DTD error signals",
  idor_probe:            "Increments/decrements numeric IDs in URL paths and query params, flags when a different 200 response with distinct content is returned",
  rate_limit_probe:      "Sends 12 rapid POST requests to auth endpoints and checks for 429 or rate-limit headers",
  cmd_injection_probe:   "Injects shell metacharacters into params and checks for echo marker output or id-command signatures",
  ssti_probe:            "Injects template expressions (Jinja2, Freemarker, ERB…) and checks if 7777×7777=60485929 is evaluated",
  stored_xss_probe:      "Submits XSS payload via POST forms, then checks submission response and adjacent pages for unescaped reflection",
  subdomain_takeover_detect: "Passive: checks each crawled page body for unclaimed-hosting-service signatures (GitHub Pages, Heroku, Netlify, S3…)",
  fetch_body:            "Fetches a specific path and checks its content",
  jwt_weak_probe:        "Finds JWTs in cookies/response body, then tests alg:none acceptance and brute-forces common HS256 weak secrets",
  graphql_probe:         "Probes known GraphQL paths (/graphql, /api/graphql…) with an introspection query and basic __typename probe",
  jwt_storage_detect:    "Passive: scans inline JavaScript for localStorage/sessionStorage.setItem calls with JWT-related key names",
  csp_unsafe:            "Passive: checks Content-Security-Policy for unsafe-inline, unsafe-eval, wildcards, and data: URI sources",
  sri_missing:           "Passive: detects external scripts or stylesheets loaded without a Subresource Integrity (integrity=) attribute",
  sourcemap_exposed:     "Passive: finds sourceMappingURL comments in JavaScript — exposes original source code to attackers",
  debug_mode:            "Passive: detects debug headers (X-Debug-Token, DebugKit, Clockwork), Python tracebacks, PHP Whoops!, and debug:true in JSON",
  cors_null_passive:     "Passive: flags Access-Control-Allow-Origin: null in responses — exploitable by sandboxed iframes",
  email_disclosure:      "Passive: scans response body for real email addresses not in mailto: links",
  internal_path_disclosure: "Passive: detects Windows or Linux filesystem paths leaked in the response body",
  backup_file_probe:     "Active: probes for backup suffixes (.bak, .old, ~, .swp) on current path and known sensitive standalone paths (.git/config, .env.bak, dump.sql…)",
  nosql_inject_probe:    "Active: injects MongoDB operators ($ne, $gt, $regex, $where) into query params and detects error signatures or auth bypass via status-code differential",
  crlf_inject_probe:     "Active: injects multiple CRLF encoding variants into URL params and checks if a sentinel header appears in the response",
  host_header_inject_probe: "Active: sends Host / X-Forwarded-Host / X-Host with an attacker domain and checks if it is reflected in the response body",
  ssi_inject_probe:      "Active: injects SSI directives (<!--#exec cmd='id'-->, <!--#printenv-->) and checks for command-output signatures",
  ldap_inject_probe:     "Active: injects LDAP filter-break characters into user/cn/email params and detects LDAP error signatures in response",
  default_creds_probe:   "Active: discovers login forms on /admin, /wp-login.php, /phpmyadmin and attempts common default credential pairs",
  el_inject_probe:       "Active: injects ${7*7}, #{7*7}, %{7*7} and Spring SpEL T() expressions and checks if the result 49 is evaluated in the response",
  cors_null_probe:       "Active: sends Origin: null and checks if the server echoes back ACAO: null",
  verb_tamper_probe:     "Active: finds paths that return 401/403 on GET, then retries with HEAD, POST, PUT, PATCH, DELETE, TRACE to detect method-based access control gaps",
  file_upload_probe:     "Active: discovers upload endpoints and tests if dangerous extensions (.php, .asp, .jsp) are accepted and potentially executed",
  prototype_pollution_probe: "Active: appends __proto__[key] and constructor[prototype][key] to URL params and detects marker reflection or error signatures",
  http_smuggling_probe:  "Active: sends a CL.0 / TE+CL probe to detect frontend/backend disagreement on HTTP/1.1 body framing",
  path_auth_bypass_probe: "Active: probes protected paths (401/403) with 13 bypass variants — double-slash, dot-segment, semicolon, Tomcat ..;/, URL-encoding, extension add, case variation",
  mass_assignment_probe: "Active: POSTs/PUTs JSON with injected privilege fields (role=admin, isAdmin=true, permissions=[*]) to profile/API endpoints and detects if server accepts or reflects them",
  jwt_role_tamper_probe: "Active: finds JWTs in responses, modifies role/isAdmin/permissions claims, re-encodes with alg:none or swapped payload, and checks if the server accepts the tampered token",
};

export default function RulesPage() {
  const [rules, setRules]                   = useState<RuleSet | null>(null);
  const [loading, setLoading]               = useState(true);
  const [modeFilter, setModeFilter]         = useState<ModeFilter>("all");
  const [severityFilter, setSeverityFilter] = useState("all");
  const [expandedId, setExpandedId]         = useState<string | null>(null);
  const [page, setPage]                     = useState(1);

  useEffect(() => {
    fetch("/api/rules")
      .then((r) => {
        if (r.status === 401) {
          redirectToLogin();
          throw new Error("Unauthorized");
        }
        if (!r.ok) throw new Error("Could not load rules");
        return r.json();
      })
      .then((p: RuleSet) => setRules(Array.isArray(p.rules) ? p : null))
      .catch(() => setRules(null))
      .finally(() => setLoading(false));
  }, []);

  const ruleList = useMemo(() => rules?.rules ?? [], [rules]);

  const filtered = useMemo(() => ruleList.filter((rule: Rule) => {
    if (modeFilter !== "all" && rule.mode !== modeFilter) return false;
    if (severityFilter !== "all" && rule.severity.toLowerCase() !== severityFilter) return false;
    return true;
  }), [ruleList, modeFilter, severityFilter]);

  const totalPages = Math.max(1, Math.ceil(filtered.length / PAGE_SIZE));
  const pageItems  = filtered.slice((page - 1) * PAGE_SIZE, page * PAGE_SIZE);

  const passiveCount = ruleList.filter((r) => r.mode === "passive").length;
  const activeCount  = ruleList.filter((r) => r.mode === "active").length;

  function applyModeFilter(v: ModeFilter) { setModeFilter(v); setPage(1); }
  function applySevFilter(v: string)      { setSeverityFilter(v); setPage(1); }

  function toggle(id: string) {
    setExpandedId((prev) => (prev === id ? null : id));
  }

  return (
    <main className="appShell">
      <NavRail />

      <section className="workbench">
        <div className="surface" style={{ marginTop: 18 }}>
          <div className="surfaceHeader">
            <div>
              <h2>Rule Library</h2>
              <span>
                {rules
                  ? `${ruleList.length} rules · v${rules.version} · ${passiveCount} passive · ${activeCount} active`
                  : "Loading…"}
              </span>
            </div>
            <div className="headerActions">
              <select
                aria-label="Filter by mode"
                className="viewSelect"
                value={modeFilter}
                onChange={(e) => applyModeFilter(e.target.value as ModeFilter)}
              >
                <option value="all">All modes</option>
                <option value="passive">Passive</option>
                <option value="active">Active</option>
              </select>
              <select
                aria-label="Filter by severity"
                className="viewSelect"
                value={severityFilter}
                onChange={(e) => applySevFilter(e.target.value)}
              >
                <option value="all">All severities</option>
                <option value="critical">Critical</option>
                <option value="high">High</option>
                <option value="medium">Medium</option>
                <option value="low">Low</option>
                <option value="info">Info</option>
              </select>
            </div>
          </div>

          {loading && <div className="mutedBlock">Loading rules…</div>}

          {!loading && rules && (
            <>
              <div className="rulesHead">
                <span />
                <span>ID</span>
                <span>Title</span>
                <span>Severity</span>
                <span>Mode</span>
              </div>

              {pageItems.map((rule: Rule) => {
                const isExpanded = expandedId === rule.id;
                const params = rule.params as Record<string, unknown>;
                const hasParams = Object.keys(params ?? {}).length > 0;

                return (
                  <div key={rule.id} className={`ruleGroup ${rule.enabled === false ? "ruleDisabled" : ""}`}>
                    <button
                      className={`ruleRecord clickable ${isExpanded ? "ruleExpanded" : ""}`}
                      onClick={() => toggle(rule.id)}
                      type="button"
                    >
                      <span className="ruleChevron">
                        {isExpanded ? <ChevronDown size={14} /> : <ChevronRight size={14} />}
                      </span>
                      <code className="ruleId">{rule.id}</code>
                      <div>
                        <span className="ruleTitle">{rule.title}</span>
                        <span className="ruleCheckLabel">
                          <code className="checkTypePill">{rule.check}</code>
                        </span>
                      </div>
                      <SeverityBadge severity={rule.severity} />
                      <span className={`modeBadge ${rule.mode}`}>{rule.mode}</span>
                    </button>

                    {isExpanded && (
                      <div className="ruleDetail">

                        {/* ── How it works ── */}
                        <div className="ruleDetailRow">
                          <span className="ruleDetailLabel">How it works</span>
                          <div className="ruleHowIt">
                            <p className="ruleHowDesc">
                              {checkLabels[rule.check] ?? rule.check}
                            </p>
                          </div>
                        </div>

                        {/* ── Confidence ── */}
                        {rule.confidence && (
                          <div className="ruleDetailRow">
                            <span className="ruleDetailLabel">Confidence</span>
                            <span className={`confidenceBadge ${rule.confidence}`}>
                              {rule.confidence}
                            </span>
                          </div>
                        )}

                        {/* ── Impact ── */}
                        {impactFor(rule.id) && (
                          <div className="ruleDetailRow">
                            <span className="ruleDetailLabel">Impact</span>
                            <p className="ruleRemediationText">{impactFor(rule.id)}</p>
                          </div>
                        )}

                        {/* ── Remediation ── */}
                        {rule.remediation && (
                          <div className="ruleDetailRow">
                            <span className="ruleDetailLabel">Remediation</span>
                            <p className="ruleRemediationText">{rule.remediation}</p>
                          </div>
                        )}

                        {/* ── Parameters ── */}
                        {hasParams && (
                          <div className="ruleDetailRow">
                            <span className="ruleDetailLabel">Parameters</span>
                            <div className="ruleParams">
                              {Object.entries(params).map(([k, v]) => (
                                <div key={k} className="ruleParam">
                                  <code>{k}</code>
                                  <span>{JSON.stringify(v)}</span>
                                </div>
                              ))}
                            </div>
                          </div>
                        )}

                        {/* ── References ── */}
                        {rule.references.length > 0 && (
                          <div className="ruleDetailRow">
                            <span className="ruleDetailLabel">References</span>
                            <ul className="ruleRefs">
                              {rule.references.map((ref) => (
                                <li key={ref}>
                                  <a href={ref} rel="noreferrer" target="_blank">{ref}</a>
                                </li>
                              ))}
                            </ul>
                          </div>
                        )}
                      </div>
                    )}
                  </div>
                );
              })}

              {filtered.length === 0 && (
                <div className="mutedBlock">No rules match the current filters.</div>
              )}

              <Pagination
                page={page}
                totalPages={totalPages}
                total={filtered.length}
                pageSize={PAGE_SIZE}
                onChange={setPage}
              />
            </>
          )}

          {!loading && !rules && (
            <div className="mutedBlock">Could not load rules from the backend.</div>
          )}
        </div>
      </section>
    </main>
  );
}
function redirectToLogin() {
  const from = `${window.location.pathname}${window.location.search}`;
  window.location.replace(`/login?from=${encodeURIComponent(from)}`);
}
