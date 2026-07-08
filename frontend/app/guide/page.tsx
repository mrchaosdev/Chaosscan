"use client";

import {
  AlertTriangle,
  BookOpen,
  CheckCircle2,
  Code2,
  Globe2,
  Info,
  KeyRound,
  Layers,
  Lock,
  Puzzle,
  ShieldAlert,
  Zap,
} from "lucide-react";
import { useEffect, useRef, useState } from "react";
import { NavRail } from "@/components/NavRail";

// -- Section types --------------------------------------------------------

interface Section {
  id: string;
  label: string;
  icon: React.ReactNode;
}

const SECTIONS: Section[] = [
  { id: "profiles",      label: "Scan Profiles",              icon: <Layers size={14} /> },
  { id: "auth",          label: "Authenticated Scanning",     icon: <KeyRound size={14} /> },
  { id: "api",           label: "API & JSON Targets",         icon: <Code2 size={14} /> },
  { id: "spa",           label: "SPA / JavaScript Apps",      icon: <Globe2 size={14} /> },
  { id: "graphql",       label: "GraphQL Targets",            icon: <Puzzle size={14} /> },
  { id: "jwt",           label: "JWT-Heavy Apps",             icon: <Lock size={14} /> },
  { id: "privesc",       label: "Privilege Escalation",       icon: <ShieldAlert size={14} /> },
  { id: "findings",      label: "Understanding Findings",     icon: <BookOpen size={14} /> },
  { id: "fp",            label: "False Positive Guide",       icon: <AlertTriangle size={14} /> },
  { id: "tips",          label: "Performance Tips",           icon: <Zap size={14} /> },
];

// -- Small components ----------------------------------------------------

function Note({ children }: { children: React.ReactNode }) {
  return (
    <div className="guideNote guideNote--info">
      <Info size={14} />
      <span>{children}</span>
    </div>
  );
}

function Tip({ children }: { children: React.ReactNode }) {
  return (
    <div className="guideNote guideNote--tip">
      <CheckCircle2 size={14} />
      <span>{children}</span>
    </div>
  );
}

function Warn({ children }: { children: React.ReactNode }) {
  return (
    <div className="guideNote guideNote--warn">
      <AlertTriangle size={14} />
      <span>{children}</span>
    </div>
  );
}

function Code({ children }: { children: React.ReactNode }) {
  return <pre className="guideCode">{children}</pre>;
}

function Tag({ color, children }: { color: "critical" | "high" | "medium" | "low" | "info"; children: React.ReactNode }) {
  return <span className={`guideSevTag guideSevTag--${color}`}>{children}</span>;
}

// -- Main page ------------------------------------------------------------

export default function GuidePage() {
  const [active, setActive] = useState("profiles");
  const contentRef = useRef<HTMLDivElement>(null);

  // Track which section is visible
  useEffect(() => {
    const observer = new IntersectionObserver(
      (entries) => {
        for (const entry of entries) {
          if (entry.isIntersecting) setActive(entry.target.id);
        }
      },
      { rootMargin: "-30% 0px -60% 0px", threshold: 0 }
    );
    SECTIONS.forEach(({ id }) => {
      const el = document.getElementById(id);
      if (el) observer.observe(el);
    });
    return () => observer.disconnect();
  }, []);

  function scrollTo(id: string) {
    document.getElementById(id)?.scrollIntoView({ behavior: "smooth", block: "start" });
  }

  return (
    <main className="appShell">
      <NavRail />

      <section className="workbench guideWorkbench">
        {/* Sticky TOC */}
        <aside className="guideToc">
          <p className="guideTocTitle">On this page</p>
          <nav>
            {SECTIONS.map(({ id, label, icon }) => (
              <button
                key={id}
                type="button"
                className={`guideTocItem ${active === id ? "active" : ""}`}
                onClick={() => scrollTo(id)}
              >
                {icon}
                {label}
              </button>
            ))}
          </nav>
        </aside>

        {/* Content */}
        <div className="guideContent" ref={contentRef}>

          {/* -- Scan Profiles -- */}
          <section id="profiles" className="guideSection">
            <h2><Layers size={18} /> Scan Profiles</h2>
            <p>
              Chaos has built-in profiles for passive review, active testing, deep Chaos coverage, and ZAP follow-up.
              Choose based on the time budget and authorization scope.
            </p>

            <div className="guideProfileGrid">
              <div className="guideProfileCard">
                <strong>Passive</strong>
                <span className="guideProfileMeta">~20 pages · no probes</span>
                <p>
                  Reads only what the browser sees - headers, cookies, HTML, JS. No HTTP attack payloads sent.
                  Safe for production at any time. Good for a quick headers + config audit.
                </p>
                <Tip>Use for initial recon or when active probes are not authorized yet.</Tip>
              </div>
              <div className="guideProfileCard">
                <strong>Standard</strong>
                <span className="guideProfileMeta">~50 pages · passive rules</span>
                <p>
                  Crawls up to 50 pages and runs all passive checks. No active injection payloads.
                  Finds configuration issues, header gaps, information disclosure.
                </p>
              </div>
              <div className="guideProfileCard guideProfileCard--full">
                <strong>Active</strong>
                <span className="guideProfileMeta">~25 pages · active rules</span>
                <p>
                  Runs active probes against a focused crawl surface - SQLi, XSS, SSRF, path traversal, JWT tampering,
                  default creds, and 60+ more checks. Can take 2-10 minutes per target.
                </p>
                <Warn>Only run Active/ZAP on systems you are authorized to test. Active probes send attack payloads.</Warn>
              </div>
              <div className="guideProfileCard guideProfileCard--full">
                <strong>Deep DAST</strong>
                <span className="guideProfileMeta">~150 pages · Chaos active + browser discovery</span>
                <p>
                  Expands Chaos route discovery with sitemap/robots/OpenAPI, form actions, JavaScript route mining,
                  and optional Playwright rendering for SPA/network routes when enabled on the backend or worker.
                </p>
              </div>
              <div className="guideProfileCard guideProfileCard--full">
                <strong>ZAP</strong>
                <span className="guideProfileMeta">~150 pages - ZAP spider/ascan</span>
                <p>
                  Uses OWASP ZAP for deeper verification on authorized engagements. Run it as a scheduled or follow-up scan,
                  not as the first scan against every customer target.
                </p>
              </div>
            </div>
          </section>

          {/* -- Authenticated Scanning -- */}
          <section id="auth" className="guideSection">
            <h2><KeyRound size={18} /> Authenticated Scanning</h2>
            <p>
              Many vulnerabilities (IDOR, privilege escalation, broken object-level auth) are only visible
              when the scanner is logged in. There are two ways to authenticate: raw headers, or a full
              login flow that Chaos performs itself before crawling.
            </p>

            <h3>Option 1: Custom headers</h3>
            <ol className="guideList">
              <li>Click the <strong>Auth</strong> button in the scan bar (key icon).</li>
              <li>Paste your headers, one per line, in <code>Key: Value</code> format.</li>
              <li>Run the scan - every request (crawl + active probes) will carry those headers.</li>
            </ol>
            <Code>{`# Session cookie (most apps)
Cookie: session=abc123; csrftoken=xyz

# Bearer token (REST APIs, SPAs)
Authorization: Bearer eyJhbGciOiJIUzI1NiJ9...

# API key
X-Api-Key: sk-live-xxxxxxxxxxxxxxxx`}</Code>

            <h3>Option 2: Login Flow</h3>
            <p>
              If the target uses a normal username/password form, enable <strong>Login Flow</strong> in the
              Auth panel instead of copying cookies by hand: give it the login URL, the field names, and a
              username/password, and Chaos signs in itself (handling hidden CSRF fields) before crawling.
              Credentials are encrypted at rest and never returned by the API.
            </p>

            <h3>Second Account (privilege-escalation testing)</h3>
            <p>
              With Login Flow enabled, turn on <strong>Second Account</strong> and give it a second,
              unrelated user&apos;s credentials (same login form). Chaos signs in as both accounts and
              re-requests whatever the first account can reach using the second account&apos;s session -
              if it succeeds, that&apos;s a confirmed cross-account access-control violation
              (<code>RS-ACTIVE-CROSS-ACCOUNT-IDOR</code>), not a guess. This replaces manually re-running
              the scan as a second user to check for horizontal privilege escalation.
            </p>

            <Tip>
              Auth headers and login credentials are never stored in scan results or returned by the API -
              headers are scrubbed and login credentials are encrypted before being written to the database.
            </Tip>

            <h3>What gets unlocked with auth</h3>
            <ul className="guideList">
              <li><strong>IDOR probe</strong> - tests numeric IDs in paths/params that only exist behind login</li>
              <li><strong>Cross-account IDOR</strong> - with a Second Account configured, confirms real cross-account access instead of guessing adjacent IDs</li>
              <li><strong>JWT role tamper</strong> - finds and tampers with JWTs the server sets after auth</li>
              <li><strong>Mass assignment</strong> - tests POST/PUT endpoints that require a valid session</li>
              <li><strong>Default creds</strong> - skips re-login, tests admin panels already behind SSO</li>
              <li>All active probes now run as an authenticated user - full attack surface exposure</li>
            </ul>
          </section>

          {/* -- API & JSON Targets -- */}
          <section id="api" className="guideSection">
            <h2><Code2 size={18} /> API &amp; JSON Targets</h2>
            <p>
              Chaos works well on REST APIs. Point it at the API base URL (e.g. <code>https://api.example.com/v1</code>).
            </p>

            <h3>What works well</h3>
            <ul className="guideList">
              <li>SQL injection, NoSQL injection, LDAP injection - detected via error signatures in JSON responses</li>
              <li>CORS misconfiguration - header-based, works regardless of content type</li>
              <li>Broken auth - rate limiting, default creds on <code>/api/admin</code></li>
              <li>Mass assignment - JSON POST/PUT bodies tested</li>
              <li>SSRF - URL-like parameters probed</li>
              <li>GraphQL introspection - detected at common paths</li>
            </ul>

            <h3>What has limited coverage</h3>
            <ul className="guideList">
              <li>
                <strong>XSS</strong> - reflected XSS has low impact on JSON APIs;
                stored XSS probes look for HTML rendering which may not apply
              </li>
              <li>
                <strong>Crawler depth</strong> - the crawler follows HTML <code>&lt;a href&gt;</code> links.
                For APIs without a frontend, set max pages low and pass a specific endpoint list manually.
              </li>
            </ul>

            <h3>Tips for API targets</h3>
            <Code>{`# Point at a specific versioned endpoint
https://api.example.com/v2

# Use Active or ZAP profile to get injection probes
# Pass auth header if endpoints require it:
Authorization: Bearer <token>
X-Api-Key: <key>`}</Code>

            <Note>
              If the API returns 404 on the base path, the crawler will still probe well-known
              paths like <code>/api</code>, <code>/graphql</code>, <code>/swagger.json</code>,
              and <code>/openapi.json</code>.
            </Note>
          </section>

          {/* -- SPA / JavaScript -- */}
          <section id="spa" className="guideSection">
            <h2><Globe2 size={18} /> SPA / JavaScript-Heavy Apps</h2>
            <p>
              Chaos primarily uses an HTTP crawler. Deep DAST can add best-effort Playwright rendering
              when browser discovery is installed and enabled on the backend or worker host. React, Vue,
              Angular, and Next.js apps that render content client-side still need auth material and enough
              route budget for meaningful coverage.
            </p>

            <h3>Limitations</h3>
            <ul className="guideList">
              <li>Without Playwright, dynamically rendered links and forms are limited to static JS route mining</li>
              <li>Browser discovery navigates same-origin GET routes but does not click through destructive workflows</li>
              <li>Content behind complex user journeys may still need targeted seed URLs or an authenticated scan</li>
            </ul>

            <h3>Workarounds</h3>
            <ol className="guideList">
              <li>
                <strong>Use Deep DAST</strong> - confirm authorization, raise the page budget, and enable
                Playwright browser discovery on the scanner host for SPA route/network capture.
              </li>
              <li>
                <strong>Scan the API backend directly</strong> - most SPAs call a REST or GraphQL API.
                Scan <code>api.example.com</code> instead of (or in addition to) the SPA frontend.
              </li>
              <li>
                <strong>Seed with known URLs</strong> - if you know the SPA has routes like
                <code>/app/dashboard</code>, <code>/app/settings</code>, scan each separately.
              </li>
              <li>
                <strong>Use passive scan on the frontend</strong> - headers, CSP, SRI, source maps,
                JWT-in-localStorage are all detected from the initial HTML + inline JS.
              </li>
            </ol>

            <Tip>
              Source map exposure (<code>RS-PASSIVE-SOURCEMAP-EXPOSED</code>) is particularly
              common in SPAs - bundlers often leave <code>{"//# sourceMappingURL="}</code> comments
              in production JS.
            </Tip>
          </section>

          {/* -- GraphQL -- */}
          <section id="graphql" className="guideSection">
            <h2><Puzzle size={18} /> GraphQL Targets</h2>
            <p>
              The GraphQL probe (<code>RS-ACTIVE-GRAPHQL</code>) automatically discovers GraphQL endpoints
              and checks for introspection exposure.
            </p>

            <h3>What it probes</h3>
            <ul className="guideList">
              <li>
                Common paths: <code>/graphql</code>, <code>/api/graphql</code>, <code>/gql</code>,
                <code>/query</code>, <code>/v1/graphql</code>, <code>/graph</code>
              </li>
              <li>
                Sends a full introspection query - if the schema is returned, it means the entire
                API surface is discoverable by attackers
              </li>
              <li>
                Falls back to <code>{"{ __typename }"}</code> if introspection is disabled - still
                confirms the endpoint is live and executable
              </li>
            </ul>

            <h3>What to do with findings</h3>
            <Code>{`# Introspection disabled in production:
# Apollo Server
const server = new ApolloServer({
  introspection: process.env.NODE_ENV !== "production"
})

# Strawberry (Python)
schema = strawberry.Schema(
  query=Query,
  extensions=[DisableIntrospectionExtension]
)`}</Code>

            <Note>
              Disabling introspection is a hardening measure, not a fix for authorization bugs.
              Always implement field-level and object-level authorization in resolvers.
            </Note>
          </section>

          {/* -- JWT Heavy Apps -- */}
          <section id="jwt" className="guideSection">
            <h2><Lock size={18} /> JWT-Heavy Apps</h2>
            <p>
              Chaos has three separate JWT-related checks that work together.
            </p>

            <div className="guideCheckRow">
              <div className="guideCheckCard">
                <code>RS-PASSIVE-JWT-IN-STORAGE</code>
                <p>
                  Detects if the app stores JWTs in <code>localStorage</code> or <code>sessionStorage</code>
                  via <code>setItem()</code> - making tokens accessible to XSS attacks.
                </p>
              </div>
              <div className="guideCheckCard">
                <code>RS-ACTIVE-JWT-WEAK</code>
                <p>
                  Finds JWTs in responses, tests <strong>alg:none</strong> (unsigned token accepted?),
                  then brute-forces 27 common HS256 weak secrets like <code>secret</code>,
                  <code>password</code>, <code>123456</code>.
                </p>
              </div>
              <div className="guideCheckCard">
                <code>RS-ACTIVE-JWT-ROLE-TAMPER</code>
                <p>
                  Modifies <code>role</code>, <code>isAdmin</code>, <code>permissions</code> claims
                  in the payload, re-signs with alg:none or keeps original signature,
                  and checks if the server accepts the tampered token.
                </p>
              </div>
            </div>

            <h3>For best results</h3>
            <ul className="guideList">
              <li>
                Run with an <strong>authenticated session</strong> - the scanner will find JWTs set
                by the server after login and attempt to tamper them
              </li>
              <li>
                If the app uses short-lived tokens (15 min), keep the scan under that window or
                refresh the session and restart
              </li>
              <li>
                A <Tag color="critical">Critical</Tag> finding from JWT-WEAK means the signing
                secret is compromised - every token the app has ever issued can be forged
              </li>
            </ul>
          </section>

          {/* -- Privilege Escalation -- */}
          <section id="privesc" className="guideSection">
            <h2><ShieldAlert size={18} /> Privilege Escalation Testing</h2>
            <p>
              Six active rules target privilege escalation bugs, covering both vertical
              (regular user reaching admin-only functionality) and horizontal (one account reaching
              another account&apos;s data) escalation. These require an authenticated session for
              maximum coverage.
            </p>

            <div className="guideTable">
              <div className="guideTableHead">
                <span>Rule</span><span>Technique</span><span>What it finds</span>
              </div>
              <div className="guideTableRow">
                <code>RS-ACTIVE-CROSS-ACCOUNT-IDOR</code>
                <span>Two real accounts</span>
                <span>Confirmed - a second, independently authenticated account can reach the first account&apos;s resources</span>
              </div>
              <div className="guideTableRow">
                <code>RS-ACTIVE-PATH-AUTH-BYPASS</code>
                <span>13 path variants</span>
                <span>Double-slash, semicolon, case, URL-encoding bypasses on 401/403 paths</span>
              </div>
              <div className="guideTableRow">
                <code>RS-ACTIVE-MASS-ASSIGN</code>
                <span>JSON field injection</span>
                <span>Injects <code>isAdmin=true</code>, <code>role=admin</code> into PUT/PATCH/POST bodies</span>
              </div>
              <div className="guideTableRow">
                <code>RS-ACTIVE-JWT-ROLE-TAMPER</code>
                <span>JWT payload swap</span>
                <span>Modifies role claims in JWT, tests if server validates them</span>
              </div>
              <div className="guideTableRow">
                <code>RS-ACTIVE-VERB-TAMPER</code>
                <span>HTTP method switch</span>
                <span>Tries HEAD/POST/PUT on paths that block GET with 403</span>
              </div>
              <div className="guideTableRow">
                <code>RS-ACTIVE-IDOR</code>
                <span>ID enumeration</span>
                <span>Increments/decrements numeric IDs in paths and query params - heuristic, lower confidence without a Second Account to confirm against</span>
              </div>
            </div>

            <h3>Testing checklist</h3>
            <ol className="guideList">
              <li>Run as a <strong>regular user</strong> (not admin), via Login Flow or auth headers</li>
              <li>Enable <strong>Active</strong> or <strong>ZAP</strong> profile to run active probes</li>
              <li>
                For horizontal escalation / IDOR, enable <strong>Second Account</strong> in Login Flow with
                a second user&apos;s credentials instead of re-running the scan manually - one scan then
                confirms cross-account access directly
              </li>
              <li>After scan, manually verify any <Tag color="high">High</Tag> or <Tag color="critical">Critical</Tag> priv-esc findings</li>
            </ol>

            <Warn>
              Mass assignment, path bypass, and the plain IDOR heuristic should always be manually verified -
              they have medium confidence because some apps intentionally allow these patterns.
              <code>RS-ACTIVE-CROSS-ACCOUNT-IDOR</code> is high confidence since it&apos;s a directly confirmed
              cross-account hit, not a guess.
            </Warn>
          </section>

          {/* -- Understanding Findings -- */}
          <section id="findings" className="guideSection">
            <h2><BookOpen size={18} /> Understanding Findings</h2>

            <h3>Severity levels</h3>
            <div className="guideSevGrid">
              <div className="guideSevRow">
                <Tag color="critical">Critical</Tag>
                <span>Exploitable immediately, leads to full system compromise, RCE, data exfiltration, or admin takeover. Fix within 24 hours.</span>
              </div>
              <div className="guideSevRow">
                <Tag color="high">High</Tag>
                <span>Significant risk - authentication bypass, stored XSS, SQL injection with confirmed output, SSRF to internal services. Fix in current sprint.</span>
              </div>
              <div className="guideSevRow">
                <Tag color="medium">Medium</Tag>
                <span>Real issue but harder to exploit or lower impact - reflected XSS, CORS misconfiguration, missing security headers on non-sensitive endpoints. Fix in next sprint.</span>
              </div>
              <div className="guideSevRow">
                <Tag color="low">Low</Tag>
                <span>Best-practice gap or defense-in-depth issue - missing SRI, email in page body, non-sensitive info disclosure. Fix when convenient.</span>
              </div>
              <div className="guideSevRow">
                <Tag color="info">Info</Tag>
                <span>Informational - technology fingerprinting, robots.txt paths, security.txt status. Use for context, not necessarily action.</span>
              </div>
            </div>

            <h3>Confidence levels</h3>
            <div className="guideSevGrid">
              <div className="guideSevRow">
                <span className="guideConfTag guideConfTag--high">High</span>
                <span>Strong evidence of vulnerability - scanner received a direct response confirming the issue (e.g., /etc/passwd content returned, SQL error message present). Low false positive rate.</span>
              </div>
              <div className="guideSevRow">
                <span className="guideConfTag guideConfTag--medium">Medium</span>
                <span>Likely real but based on heuristics - behavior changed significantly, but manual confirmation recommended before reporting to client.</span>
              </div>
              <div className="guideSevRow">
                <span className="guideConfTag guideConfTag--low">Low</span>
                <span>Possible finding - indirect evidence only. Always verify manually before including in a report.</span>
              </div>
            </div>
          </section>

          {/* -- False Positive Guide -- */}
          <section id="fp" className="guideSection">
            <h2><AlertTriangle size={18} /> False Positive Guide</h2>
            <p>
              Some checks have higher false positive rates by design. Here is what to verify manually.
            </p>

            <div className="guideTable">
              <div className="guideTableHead">
                <span>Check</span><span>FP risk</span><span>How to verify</span>
              </div>
              <div className="guideTableRow">
                <code>sql_error_probe</code>
                <span className="fpRisk fpRisk--low">Low</span>
                <span>Manually confirm the SQL error message is from the DB, not a generic error page</span>
              </div>
              <div className="guideTableRow">
                <code>ssrf_probe</code>
                <span className="fpRisk fpRisk--medium">Medium</span>
                <span>Cloud metadata responses may be blocked by WAF. Use an OOB server to confirm blind SSRF</span>
              </div>
              <div className="guideTableRow">
                <code>reflected_xss_probe</code>
                <span className="fpRisk fpRisk--low">Low</span>
                <span>Scanner confirms <code>&lt;</code> and <code>&gt;</code> are unescaped. Verify the exact injection point renders JS</span>
              </div>
              <div className="guideTableRow">
                <code>mass_assignment_probe</code>
                <span className="fpRisk fpRisk--high">Medium</span>
                <span>Some APIs echo back all input. Verify you can actually perform privileged actions with the elevated role</span>
              </div>
              <div className="guideTableRow">
                <code>jwt_role_tamper_probe</code>
                <span className="fpRisk fpRisk--medium">Medium</span>
                <span>A 200 response does not always mean escalation succeeded. Check if the returned data is actually privileged</span>
              </div>
              <div className="guideTableRow">
                <code>path_auth_bypass_probe</code>
                <span className="fpRisk fpRisk--low">Low</span>
                <span>Confirm the bypassed path returns actual protected content, not a redirect or error page with status 200</span>
              </div>
              <div className="guideTableRow">
                <code>default_creds_probe</code>
                <span className="fpRisk fpRisk--low">Low</span>
                <span>Scanner checks for redirect away from login page and absence of error keywords. Manually confirm admin access</span>
              </div>
              <div className="guideTableRow">
                <code>http_smuggling_probe</code>
                <span className="fpRisk fpRisk--high">High</span>
                <span>Very low confidence by design. Requires a dedicated tool (Burp Suite HTTP Request Smuggler) to confirm</span>
              </div>
              <div className="guideTableRow">
                <code>prototype_pollution_probe</code>
                <span className="fpRisk fpRisk--high">High</span>
                <span>Most findings are low confidence. Use a browser + devtools to confirm actual prototype chain modification</span>
              </div>
            </div>
          </section>

          {/* -- Performance Tips -- */}
          <section id="tips" className="guideSection">
            <h2><Zap size={18} /> Performance Tips</h2>

            <h3>Speed up scans</h3>
            <ul className="guideList">
              <li>
                <strong>Lower max pages</strong> for initial recon - 10 pages finds most header/config
                issues without a long crawl
              </li>
              <li>
                Use <strong>Standard</strong> first, then <strong>Active/ZAP</strong> on interesting areas only
              </li>
              <li>
                <strong>Queue mode</strong> (via Scan Jobs) runs in the background worker -
                submit multiple targets and they process in parallel
              </li>
            </ul>

            <h3>Reduce noise</h3>
            <ul className="guideList">
              <li>
                Set <code>max pages</code> to 5-10 for APIs - most endpoints are at depth 1
              </li>
              <li>
                For staging environments, disable rate-limit probe to avoid filling the WAF log
              </li>
              <li>
                Use <code>info</code> severity filter to hide low-signal findings when presenting to clients
              </li>
            </ul>

            <h3>When scans time out</h3>
            <ul className="guideList">
              <li>
                The backend timeout per HTTP request is 10 seconds - slow targets may result in
                fewer crawled pages
              </li>
              <li>
                Active probes (path traversal, SSRF) send many requests. For very slow targets,
                use Standard profile first to map the surface, then Active/ZAP with lower max pages
              </li>
            </ul>

            <Code>{`# Environment variables to tune performance
Chaos_TIMEOUT_SECS=12       # per-request timeout
Chaos_MAX_PAGES_CAP=200     # upper bound on crawl depth (default: 100)
Chaos_MAX_BODY_BYTES=2097152 # max response body read (default: 1MB)`}</Code>
          </section>

        </div>
      </section>
    </main>
  );
}






