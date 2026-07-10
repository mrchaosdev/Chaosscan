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

// Per-rule "what actually happens if this is exploited" text, keyed by exact
// rule id (not a shared category like owasp/cwe above) since impact genuinely
// differs between rules that share a CWE bucket -- e.g. a leaked DB backup
// and a directory listing are both CWE-538 but have very different blast
// radius. Frontend-only, same pattern as owaspFor/cweFor: no backend/DB
// change needed, degrades to nothing shown for unmapped/external-engine ids
// (nmap-*/nikto-*/zap alert ids).
const IMPACT_BY_ID: Record<string, string> = {
  "RS-HEADER-CSP": "Without CSP, a single successful XSS injection can run arbitrary attacker JavaScript in visitors' browsers with no browser-level containment — session theft, credential harvesting, or full page takeover.",
  "RS-HEADER-XFO": "The site can be embedded in a hidden iframe on an attacker's page, tricking logged-in users into clicking real buttons (transfer funds, change settings) while believing they're interacting with something else.",
  "RS-HEADER-XCTO": "Browsers may MIME-sniff a response into a different content type than declared, letting an attacker-controlled upload be interpreted and executed as HTML/JS if it's ever served back to a browser.",
  "RS-HEADER-HSTS": "Any HTTP request to this host — including the very first visit — can be intercepted and downgraded by a network attacker (e.g. on public WiFi), letting them read or tamper with traffic before HTTPS is enforced.",
  "RS-HEADER-REFERRER": "Full URLs — which can contain session tokens, search queries, or internal paths in the query string — leak to every third-party resource and outbound link's server via the Referer header.",
  "RS-HEADER-PERMISSIONS": "Embedded third-party scripts and iframes can access sensitive browser APIs (camera, microphone, geolocation) by default, since nothing at the page level opts out on their behalf.",
  "RS-HEADER-COEP": "Enables cross-origin side-channel attacks (Spectre-style timing attacks) that COEP is designed to block, and prevents safe use of powerful browser APIs that require cross-origin isolation.",
  "RS-HEADER-COOP": "A malicious page that opens this site in a popup retains a live JavaScript reference to it (window.opener), enabling reverse-tabnabbing and cross-window attacks.",
  "RS-DISCLOSE-SERVER": "Reveals the exact web server software/version, letting an attacker instantly narrow their exploit search to known CVEs for that specific version instead of guessing.",
  "RS-DISCLOSE-POWERED": "Reveals the app framework/version, letting an attacker fingerprint the stack and target framework-specific known vulnerabilities.",
  "RS-DISCLOSE-ASPNET": "Lets an attacker look up known deserialization/ViewState vulnerabilities tied to that exact ASP.NET version.",
  "RS-DISCLOSE-ASPNETMVC": "Lets an attacker look up known vulnerabilities tied to that exact ASP.NET MVC version, narrowing their exploit search.",
  "RS-DISCLOSE-BACKEND": "Leaks internal network naming/topology (e.g. an origin server hostname behind a CDN), giving an attacker a map of infrastructure to target directly, bypassing any CDN/WAF in front of the public hostname.",
  "RS-DISCLOSE-DEBUG-TOKEN": "The debug token can be used to open the Symfony profiler for that request, which can reveal environment variables, database queries, session contents, and stack traces.",
  "RS-DISCLOSE-CHROMELOGGER": "Server-side debug/log data (variable dumps, internal state) is sent to every visitor's browser via response headers, often including data never meant to leave the server.",
  "RS-CORS-WILDCARD": "Any website on the internet can make authenticated cross-origin requests to this API from a victim's browser and read the response, bypassing the same-origin protection that normally isolates user data between sites.",
  "RS-COOKIE-FLAGS": "A session cookie without HttpOnly can be stolen via any XSS; without Secure it can be sent over plain HTTP and intercepted; without SameSite it's attached to cross-site requests — each independently enables session hijacking or CSRF.",
  "RS-SESSION-URL": "Session tokens in URLs get logged in browser history, proxy/server access logs, and the Referer header of any outbound link — any of which can be used to hijack the session later.",
  "RS-CACHE-SENSITIVE": "Pages containing personal or session-scoped data can be cached by shared proxies or stored in browser disk cache, letting a later user of the same machine/network view another user's page via the back button or local cache.",
  "RS-FORM-CSRF": "An attacker can host a page that silently submits this form on a logged-in victim's behalf, performing state-changing actions (password change, purchase, data deletion) without the victim's knowledge or consent.",
  "RS-FORM-PASSWORD-HTTP": "Credentials are submitted in plaintext, readable by anyone on the network path (public WiFi, a compromised router, an ISP) via a trivial traffic capture.",
  "RS-MIXED-CONTENT": "The HTTP sub-resource can be intercepted and swapped by a network attacker (e.g. malicious JS injected into an image/script load), compromising the page despite it showing as HTTPS.",
  "RS-INFO-ERRORS": "Stack traces and error output often reveal file paths, framework/library versions, and SQL fragments — a roadmap for crafting more precise follow-up attacks.",
  "RS-INFO-SECRETS": "A live API key, token, or credential visible in a response can be extracted and reused directly by anyone who views it — no further exploitation needed.",
  "RS-INFO-PRIVATE-IP": "Reveals internal network addressing, useful for an attacker planning SSRF payloads or already-pivoted lateral movement inside the network.",
  "RS-CONTENT-COMMENT": "Developer notes, disabled endpoints, or credentials left in HTML comments are visible to anyone who views page source — no tooling required.",
  "RS-DIR-LISTING": "The full file/folder structure of that path is visible, letting an attacker discover backup files, hidden scripts, or config files that were never meant to be found by guessing.",
  "RS-ACTIVE-FILES-VCS": "A `.git`/`.svn` directory lets an attacker reconstruct the entire source code history, including secrets that were committed and later \"removed\" but still exist in history.",
  "RS-ACTIVE-FILES-ENV": "Directly exposes live database credentials, API keys, and secret keys used by the running application — an attacker can use them immediately, with no further exploitation required.",
  "RS-ACTIVE-FILES-BACKUP": "A downloadable copy of the database or backup archive typically contains every user's data — emails, password hashes, PII — in one file, and password hashes can be cracked offline at leisure once downloaded.",
  "RS-ACTIVE-FILES-DEBUG": "Debug/admin tooling left reachable in production often allows code execution, configuration changes, or direct data access without authentication.",
  "RS-ACTIVE-FILES-LOG": "Application logs frequently contain session tokens, user input (including accidentally logged passwords), stack traces, and internal request details.",
  "RS-ACTIVE-FILES-FRAMEWORK": "Exposed framework management consoles (e.g. Spring Actuator, Rails console) often allow arbitrary code execution or full application reconfiguration.",
  "RS-ACTIVE-FILES-API": "Reveals the complete API surface, including undocumented/internal endpoints and parameter names, shortcutting an attacker's reconnaissance phase.",
  "RS-ACTIVE-FILES-SOURCE": "Attacker can read the application's actual logic, including any hardcoded secrets, business-logic flaws, or validation gaps that black-box testing wouldn't reveal.",
  "RS-ACTIVE-FILES-KEYS": "A leaked private key lets an attacker impersonate the server (intercept/decrypt TLS traffic) or, if it's an SSH/signing key, gain direct server access or forge signed artifacts.",
  "RS-ACTIVE-TRACE": "TRACE can be used for Cross-Site Tracing to bypass HttpOnly cookie protections; unrestricted PUT/DELETE can let an attacker upload or remove arbitrary files if access control isn't separately enforced.",
  "RS-ACTIVE-CORS-REFLECT": "Worse than a CORS wildcard — the origin is reflected AND typically allows credentials, so any malicious site can make authenticated requests as the victim and read the response.",
  "RS-ACTIVE-OPEN-REDIRECT": "An attacker crafts a link that starts on this trusted domain (bypassing spam/phishing filters and user suspicion) but redirects to a phishing or malware site.",
  "RS-ACTIVE-SQL-ERROR": "Confirms the input reaches a SQL query unsanitized and reveals database type/schema/query structure — the foundation for building a working SQL injection exploit to extract or modify data.",
  "RS-ACTIVE-RATE-LIMIT": "Login and other sensitive endpoints can be brute-forced at unlimited speed — password guessing, OTP guessing, or credential-stuffing attacks succeed far faster and go undetected.",
  "RS-ACTIVE-CMD-INJECT": "Attacker executes arbitrary operating-system commands on the server with the application's privileges — effectively full server compromise.",
  "RS-ACTIVE-SSTI": "Attacker-controlled input is evaluated as template code, typically leading to full remote code execution on the server.",
  "RS-ACTIVE-STORED-XSS": "Malicious script persists in the application and executes automatically for every user (including admins) who views the affected page — session theft or account takeover at scale, not just a single victim.",
  "RS-PASSIVE-SUBDOMAIN-TAKEOVER": "A DNS record still points to a decommissioned third-party service; an attacker can claim that service and serve arbitrary content, including phishing or malware, from a trusted subdomain of this site.",
  "RS-PASSIVE-SUBDOMAIN-ENUM": "Expands the attacker's target list to related hosts that may be less hardened than the main site (staging, internal tools, forgotten legacy apps).",
  "RS-HDR-PERMISSIONS-POLICY": "Embedded third-party scripts and iframes can access sensitive browser APIs (camera, microphone, geolocation) by default, since nothing at the page level opts out on their behalf.",
  "RS-ACTIVE-IDOR": "By simply changing an ID in a request, a user can view or modify another user's data or resources that should be private to them.",
  "RS-ACTIVE-CROSS-ACCOUNT-IDOR": "Verified with two real accounts — one user genuinely can read or act on another user's data, not just a theoretical possibility. This is a live data-exposure condition affecting every customer of the app, not a guess.",
  "RS-ACTIVE-XXE": "Attacker-supplied XML can read arbitrary local files on the server, make the server issue outbound requests (SSRF), or in some configurations cause denial of service or remote code execution.",
  "RS-ACTIVE-PATH-TRAVERSAL": "Attacker reads arbitrary files outside the intended directory — source code, config files, credentials, or system files — and in LFI cases can sometimes escalate to code execution.",
  "RS-ACTIVE-SSRF": "Attacker makes the server issue requests on their behalf, reaching internal-only services or cloud metadata endpoints (often yielding cloud credentials) it couldn't reach directly.",
  "RS-ACTIVE-XSS-REFLECT": "Attacker crafts a malicious link that, when clicked by a victim, executes arbitrary JavaScript in the victim's authenticated session — session theft or actions performed as that user.",
  "RS-ACTIVE-XSS-DOM": "The payload never touches the server (often via the URL fragment), so server-side WAFs and logging are blind to it — an attacker can steal sessions or hijack the page purely client-side.",
  "RS-ACTIVE-ROBOTS": "robots.txt is meant to guide search engines, not restrict access — listed \"hidden\" paths are effectively a public map of admin panels or internal tools for anyone who reads the file.",
  "RS-ACTIVE-SECURITY-TXT": "Researchers who find a real vulnerability have no clear, trusted channel to report it responsibly, increasing the odds it's disclosed publicly or sold instead of fixed quietly.",
  "RS-ACTIVE-JWT-WEAK": "Attacker can forge arbitrary valid tokens — including as any user, such as an admin — by exploiting alg:none or a crackable weak signing secret: complete authentication bypass.",
  "RS-ACTIVE-GRAPHQL": "Introspection reveals the entire schema including unreleased/internal fields and mutations, and injection flaws in resolvers can leak or modify data outside intended access rules.",
  "RS-ACTIVE-OPENAPI-SCHEMA": "Exposes the complete API surface, including endpoints not meant for public/external use, giving an attacker a ready-made target list instead of having to guess.",
  "RS-PASSIVE-JWT-IN-STORAGE": "Tokens in Web Storage are readable by any JavaScript on the page, so a single XSS anywhere on the site lets an attacker exfiltrate the token directly (unlike an HttpOnly cookie).",
  "RS-PASSIVE-CSP-UNSAFE": "'unsafe-inline'/'unsafe-eval' effectively neutralize CSP's XSS protection — the policy exists but doesn't actually stop an injected script from running.",
  "RS-PASSIVE-SRI-MISSING": "If the third-party CDN/host serving the script is ever compromised, the malicious replacement script runs on this site with no verification, since nothing checks its integrity.",
  "RS-PASSIVE-SOURCEMAP-EXPOSED": "Lets an attacker reconstruct readable, original source code (including comments and variable names) from minified JS, dramatically easing client-side logic and vulnerability analysis.",
  "RS-PASSIVE-DEBUG-MODE": "Debug mode in production typically discloses stack traces, environment variables, and internal state on error, and sometimes exposes interactive debug consoles that allow code execution.",
  "RS-PASSIVE-TECH-FINGERPRINT": "Identifies the exact frameworks/libraries in use, letting an attacker pull a targeted list of known CVEs instead of testing blindly.",
  "RS-PASSIVE-CORS-NULL": "The \"null\" origin is sent by sandboxed iframes, local HTML files, and some redirect chains — accepting it lets an attacker's page bypass CORS restrictions via one of these techniques.",
  "RS-PASSIVE-EMAIL-DISCLOSURE": "Harvested addresses feed phishing and credential-stuffing target lists; internal-looking addresses can also hint at organizational structure.",
  "RS-PASSIVE-INTERNAL-PATH": "Reveals server filesystem layout or usernames — useful context for crafting path traversal/LFI payloads and general reconnaissance.",
  "RS-PASSIVE-SENSITIVE-DATA": "A live API key, private key, or database connection string visible in a response can be used directly by anyone who views it — immediate compromise, no further exploitation needed.",
  "RS-PASSIVE-BACKUP-FILE": "Editor swap files, `~` backups, and `.tmp` files can contain a recent, possibly uncommitted snapshot of source code or config, including secrets not present in the deployed/reviewed version.",
  "RS-ACTIVE-NOSQL-INJECT": "Attacker manipulates query operators to bypass authentication checks (e.g. login) or extract/modify data outside the intended query logic.",
  "RS-ACTIVE-CRLF-INJECT": "Attacker injects extra headers or a separate HTTP response into the stream, enabling response splitting, cache poisoning, or reflected XSS via a header-injection path input filters don't expect.",
  "RS-ACTIVE-HOST-HEADER-INJECT": "If the app trusts the Host header (e.g. for password-reset links or cache keys), an attacker can poison password-reset emails to point to an attacker-controlled domain, capturing reset tokens.",
  "RS-ACTIVE-SSI-INJECT": "Attacker-controlled SSI directives execute on the server, typically leading to file disclosure or remote code execution.",
  "RS-ACTIVE-LDAP-INJECT": "Attacker manipulates LDAP queries to bypass authentication or extract directory data (user lists, org structure, sometimes credentials) they shouldn't have access to.",
  "RS-ACTIVE-DEFAULT-CREDS": "Full administrative access to the application using publicly known default credentials — no exploitation skill required at all.",
  "RS-ACTIVE-EL-INJECT": "Attacker-controlled expressions are evaluated server-side, typically leading to full remote code execution — the same severity class as SSTI.",
  "RS-ACTIVE-CORS-NULL": "Confirmed via a live probe that the \"null\" origin (sent by sandboxed iframes, local HTML files, and some redirect chains) is accepted, letting an attacker's page bypass CORS restrictions.",
  "RS-ACTIVE-VERB-TAMPER": "Access-control checks written only for GET/POST can be bypassed by using a different HTTP verb, letting an attacker reach a resource or action that should have been blocked.",
  "RS-ACTIVE-FILE-UPLOAD": "An attacker can upload an executable file (e.g. a web shell) disguised as a normal upload, and if it lands in a web-servable directory, achieve remote code execution on the server.",
  "RS-ACTIVE-PROTOTYPE-POLLUTION": "Attacker-controlled input pollutes JavaScript's Object.prototype, which can silently corrupt application logic across the page or, in vulnerable code paths, escalate to XSS or an access-control bypass.",
  "RS-ACTIVE-HTTP-SMUGGLING": "Attacker desynchronizes how the front-end proxy and back-end server parse request boundaries, smuggling a hidden request that gets processed as if it came from another — potentially privileged — user: cache poisoning, request hijacking, or auth bypass.",
  "RS-ACTIVE-PATH-AUTH-BYPASS": "A protected path can be reached by varying its exact form (trailing slash, case, encoding, extra segments), bypassing the access-control rule guarding the canonical path.",
  "RS-ACTIVE-MASS-ASSIGN": "Attacker adds extra fields to a request (e.g. \"isAdmin\": true) that the backend blindly binds to the underlying object, granting privileges or modifying data the API was never meant to expose.",
  "RS-ACTIVE-JWT-ROLE-TAMPER": "If the app doesn't strictly re-verify claims server-side, an attacker can modify their own token's role/permission claim (e.g. \"role\":\"admin\") client-side and be treated as a higher-privileged user.",
};

export function impactFor(id: string): string | null {
  return IMPACT_BY_ID[id] ?? null;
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
