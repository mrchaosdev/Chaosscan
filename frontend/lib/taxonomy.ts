// Maps a Chaos rule id to security taxonomy metadata (OWASP Top 10, CWE) and
// derives an approximate CVSS band from severity. Pattern-matched on the rule id
// so new rules are covered without enumerating every one.

import type { Severity } from "@/lib/types";

type Entry = { test: RegExp; owasp: string; cwe: string };

const ENTRIES: Entry[] = [
  { test: /SQL/,                              owasp: "A03", cwe: "CWE-89" },
  { test: /XSS/,                              owasp: "A03", cwe: "CWE-79" },
  { test: /SSRF/,                             owasp: "A10", cwe: "CWE-918" },
  { test: /XXE/,                              owasp: "A05", cwe: "CWE-611" },
  { test: /SSTI|EL-INJECT|SSI-INJECT/,        owasp: "A03", cwe: "CWE-94" },
  { test: /CMD|COMMAND/,                      owasp: "A03", cwe: "CWE-78" },
  { test: /NOSQL/,                            owasp: "A03", cwe: "CWE-943" },
  { test: /LDAP/,                             owasp: "A03", cwe: "CWE-90" },
  { test: /JWT/,                              owasp: "A02", cwe: "CWE-347" },
  { test: /TRAVERSAL|LFI/,                    owasp: "A01", cwe: "CWE-22" },
  { test: /IDOR|PATH-AUTH|MASS-ASSIGN|VERB/,  owasp: "A01", cwe: "CWE-639" },
  { test: /OPEN-REDIRECT/,                    owasp: "A01", cwe: "CWE-601" },
  { test: /CSRF/,                             owasp: "A01", cwe: "CWE-352" },
  { test: /UPLOAD/,                           owasp: "A04", cwe: "CWE-434" },
  { test: /PROTOTYPE/,                        owasp: "A08", cwe: "CWE-1321" },
  { test: /DEFAULT-CRED/,                     owasp: "A07", cwe: "CWE-1392" },
  { test: /RATE-LIMIT/,                       owasp: "A07", cwe: "CWE-307" },
  { test: /COOKIE|SESSION/,                   owasp: "A07", cwe: "CWE-614" },
  { test: /HSTS|HTTPS|MIXED/,                 owasp: "A02", cwe: "CWE-319" },
  { test: /SECRET|KEYS|ENV/,                  owasp: "A02", cwe: "CWE-798" },
  { test: /CRLF|HOST-HEADER|SMUGGLING/,       owasp: "A03", cwe: "CWE-113" },
  { test: /CORS/,                             owasp: "A05", cwe: "CWE-942" },
  { test: /GRAPHQL/,                          owasp: "A05", cwe: "CWE-16" },
  { test: /CSP|HEADER|XFO|XCTO|REFERRER|PERMISSIONS|COEP|COOP|SRI/, owasp: "A05", cwe: "CWE-693" },
  { test: /FILE|BACKUP|VCS|SOURCE|LOG|DEBUG|DIR-LISTING|TRACE/,     owasp: "A05", cwe: "CWE-538" },
  { test: /DISCLOSE|INFO|COMMENT|EMAIL|INTERNAL-PATH|FINGERPRINT|SUBDOMAIN|SOURCEMAP|PRIVATE-IP/, owasp: "A05", cwe: "CWE-200" },
];

export const OWASP_LABELS: Record<string, string> = {
  A01: "Broken Access Control",
  A02: "Cryptographic Failures",
  A03: "Injection",
  A04: "Insecure Design",
  A05: "Security Misconfiguration",
  A06: "Vulnerable Components",
  A07: "Auth Failures",
  A08: "Data Integrity Failures",
  A09: "Logging Failures",
  A10: "SSRF",
};

function match(id: string): Entry | null {
  const upper = (id ?? "").toUpperCase();
  return ENTRIES.find((e) => e.test.test(upper)) ?? null;
}

export function owaspFor(id: string): string | null {
  return match(id)?.owasp ?? null;
}

export function cweFor(id: string): string | null {
  return match(id)?.cwe ?? null;
}

const CVSS_BAND: Record<string, number> = {
  critical: 9.6,
  high: 7.8,
  medium: 5.4,
  low: 3.3,
  info: 0,
};

export function cvssFor(severity: Severity): number | null {
  const v = CVSS_BAND[String(severity).toLowerCase()];
  return v === undefined || v === 0 ? null : v;
}

export function cvssLabel(severity: Severity): string {
  const v = cvssFor(severity);
  return v === null ? "-" : v.toFixed(1);
}
