# Chaos Security QA One-Pagers

## One-Pager 1: Security QA as a Service

### Positioning

Chaos is a Security QA service for teams shipping web applications. It gives clients a repeatable way to catch security bugs, configuration gaps, exposed secrets, and release-blocking web risks before attackers or customers find them.

This is not a general functional QA service and not a full manual penetration test. It is a scalable security-focused QA layer: authorized dynamic testing, analyst review, evidence-backed reporting, remediation guidance, and retesting.

### What The Client Buys

The client buys a managed web security QA process:

- Authorized scanning of agreed web targets, APIs, and customer portals.
- Passive hygiene checks for headers, cookies, CORS, cache control, mixed content, information disclosure, source maps, exposed files, and JavaScript bundle leaks.
- Active DAST checks for injection, XSS, SSRF-style issues, XXE, path traversal, auth bypass, IDOR, JWT weaknesses, GraphQL exposure, mass assignment, file upload risks, default credentials, and related web bug classes.
- Authenticated testing using client-provided test accounts, cookies, bearer tokens, API keys, or a configured login flow.
- Evidence-backed findings with severity, confidence, affected URLs, request/response evidence where available, impact, and remediation guidance.
- Human triage before delivery so false positives and low-signal noise do not become raw client output.
- Client-ready reports in PDF, Markdown, HTML, or JSON.
- Retesting and recurring scan comparison to show new, recurring, and fixed issues over time.

### Operating Model

1. Scope and authorization
   - Confirm written permission, approved domains, time window, exclusions, and the client approver.
   - Decide whether the engagement is passive-only, active DAST, authenticated workflow, release gate, or recurring monitoring.

2. Run the assessment
   - Use Baseline Hygiene for a safe first look.
   - Use Client Acceptance or OWASP DAST for standard client-ready active testing.
   - Use Deep DAST when broader route discovery and API surface coverage are needed.
   - Use Authenticated Workflow when meaningful risk sits behind login.
   - Use ZAP, Nmap, or Nikto as supporting engines where useful.

3. Review and validate
   - Prioritize Critical and High issues first.
   - Confirm evidence, confidence, scope, and affected URLs.
   - Mark false positives or low-confidence findings internally.
   - Add clear remediation notes where the client needs practical next steps.

4. Deliver and retest
   - Deliver a polished report with scope, methodology, findings, impact, evidence, and remediation.
   - Offer retest after fixes.
   - For retainers, compare repeat scans to show what is new, fixed, or recurring.

### Deliverables

- Executive summary of current web security posture.
- Prioritized finding list by severity and confidence.
- Evidence appendix for analyst/client verification.
- Affected URL grouping to avoid noisy duplicate reports.
- Remediation guidance and workflow status.
- Optional ISO 27001 technical evidence mapping for vulnerability management, configuration management, secure coding, and security testing controls.
- Retest report showing fixed, recurring, and newly introduced issues.

### Best-Fit Clients

- SaaS teams shipping web apps quickly.
- Agencies or studios building client-facing products.
- AI-assisted or "vibe-coded" startups likely to leak secrets in JavaScript bundles, debug routes, or misconfigured APIs.
- Teams without an internal AppSec function.
- Teams that need a lightweight release security gate before launches.

### Boundaries

Chaos is strongest at externally observable web and API security QA. It does not replace:

- Manual penetration testing for complex business logic.
- Secure code review.
- Functional QA or regression testing.
- Accessibility, performance, device/browser compatibility, or product requirement testing.
- Cloud/IAM/endpoint security assessment outside the approved web target scope.

The safe client promise is: we provide a repeatable Security QA layer that finds and validates practical web risks, produces clear evidence, and helps teams fix and retest faster.

---

## One-Pager 2: 10-Minute Proof-of-Work Bug Hook

### Goal

Find one or two high-signal, client-relevant security issues with minimal analyst effort, then use the result as a free proof-of-work hook for outreach.

The promise is not "we will always find a critical bug in 10 minutes." The promise is: "We can run a fast, authorized surface-risk sweep and show you what we can already see from the outside."

### Constraints

- Target volume: 10+ clients.
- Analyst effort: around 10 minutes per client.
- Scope: one approved public web target per client.
- Output: short, credible, evidence-backed mini-report.
- Safety: passive baseline by default; active checks only when written authorization explicitly allows them.

### Fast Workflow

1. Confirm permission and target
   - Get written approval for the exact domain or URL.
   - Use only the approved target.
   - Do not test login flows or active payloads unless explicitly authorized.

2. Run a quick scan
   - Start with Baseline Hygiene or a low URL cap Chaos scan.
   - Use around 10 to 20 URLs for speed.
   - If the client has authorized active testing, run a focused Client Acceptance scan with a small URL cap.

3. Look for high-signal findings
   - Exposed API keys, tokens, private keys, connection strings, or secrets.
   - Source maps or bundled JavaScript revealing internal routes, logic, or endpoints.
   - Dangerous CORS behavior.
   - Weak cookies on auth-like pages.
   - Missing CSP or security headers on sensitive surfaces.
   - Exposed admin/debug files, environment files, backup files, OpenAPI/Swagger, or GraphQL introspection.
   - Publicly visible error/debug output.
   - Open services or obvious web server hardening gaps if Nmap/Nikto is in scope.

4. Triage quickly
   - Keep only findings with clear evidence and client impact.
   - Drop noisy best-practice items unless they tell a strong story.
   - Do not send raw scanner output.

5. Send the hook
   - Include the target, date, method, and authorization note.
   - Show the top 1 to 3 findings.
   - For each finding, include impact, evidence, and a simple fix direction.
   - Close with what a paid engagement would cover next.

### 10-Minute Analyst Checklist

- 1 min: confirm scope and open the target.
- 2 min: run Baseline Hygiene / low-cap Chaos scan.
- 2 min: scan the finding list for secrets, CORS, exposed files, auth/cookie issues, source maps, and debug output.
- 3 min: open evidence for the best 1 to 3 findings and remove anything weak.
- 2 min: export or write a short proof-of-work note.

### Mini-Report Template

**Subject:** Quick security QA snapshot for `<client-domain>`

**Scope:** `<approved target>`

**Method:** Fast external Security QA sweep using Chaos. Passive baseline by default; no authenticated testing unless separately authorized.

**Top observations:**

1. `<Finding title>`
   - Impact: `<what could go wrong>`
   - Evidence: `<specific URL/header/response/JS bundle detail>`
   - Suggested fix: `<plain remediation>`

2. `<Finding title>`
   - Impact: `<what could go wrong>`
   - Evidence: `<specific URL/header/response/JS bundle detail>`
   - Suggested fix: `<plain remediation>`

3. `<Finding title>`
   - Impact: `<what could go wrong>`
   - Evidence: `<specific URL/header/response/JS bundle detail>`
   - Suggested fix: `<plain remediation>`

**What we would do in a full engagement:**

- Confirm and expand coverage across more URLs and app areas.
- Add authenticated testing with safe test accounts.
- Run deeper DAST and supporting engine checks where authorized.
- Validate Critical/High issues manually before delivery.
- Provide a client-ready report, remediation guidance, and retest.

### Why This Scales

- Same workflow works across many clients.
- Low URL caps keep scan time predictable.
- Findings are automatically grouped and exportable.
- Analyst time goes into selecting credible proof, not manually building every report.
- Recurring jobs allow the same client to become an ongoing retainer instead of a one-off scan.

### Outreach Positioning

Use the proof-of-work as a wedge:

"We ran a quick authorized Security QA sweep against the approved target and found a few issues worth fixing. This is the kind of signal we can produce quickly; a full engagement would cover authenticated workflows, deeper DAST, validation, reporting, and retesting."

