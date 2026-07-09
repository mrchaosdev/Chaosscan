#!/usr/bin/env node

// DOM-based XSS prober. Renders each candidate URL in headless Chromium with
// an execution payload injected into the URL fragment (#...) and each query
// parameter, and reports ONLY confirmed execution: a payload counts as a
// finding solely when it actually runs JavaScript, observed via a callback
// the page can only reach by executing (`window.__chaosFired`) plus a native
// dialog handler. This is deliberately zero-false-positive — reflected-source
// matching lives in the in-band reflected/stored XSS checks; this catches the
// DOM sinks (innerHTML/document.write/eval/location.hash parsing) those can't
// see, especially fragment-sourced XSS that never reaches the server at all.
//
// Shares the auth/launch/same-origin-sandbox harness with
// scripts/browser-discover.mjs (intentionally duplicated rather than shared,
// to avoid touching that proven script).

const input = await readStdinJson();
if (!input?.target) {
  finish({ findings: [], warnings: ["DOM XSS probe requires a target URL in stdin JSON."] });
}
const warnings = [];

const playwright = await loadPlaywright();
if (!playwright) {
  finish({
    findings: [],
    warnings: ["Playwright is not installed; install it and Chromium to enable DOM XSS detection."]
  });
}

const baseUrl = new URL(input.target);
const maxUrls = clampNumber(input.maxUrls, 1, 200, 15);
const timeoutMs = clampNumber(input.timeoutMs, 5000, 180000, 60000);
const deadline = Date.now() + timeoutMs;

const { extraHeaders, cookies } = splitBrowserAuthHeaders(input.customHeaders ?? {}, baseUrl);

// Each payload, IF it executes, calls window.__chaosFired('<token>','<sink>').
// {TOKEN} is replaced per-injection so a fire maps to exactly one attempt.
const payloadTemplates = [
  { sink: "img-onerror", value: `<img src=x onerror="window.__chaosFired('{TOKEN}','img-onerror')">` },
  { sink: "svg-onload", value: `<svg onload="window.__chaosFired('{TOKEN}','svg-onload')">` },
  { sink: "attr-break", value: `"><img src=x onerror="window.__chaosFired('{TOKEN}','attr-break')">` },
  { sink: "js-uri", value: `javascript:window.__chaosFired('{TOKEN}','js-uri')` },
  { sink: "js-break", value: `';window.__chaosFired('{TOKEN}','js-break');//` },
  { sink: "js-direct", value: `window.__chaosFired('{TOKEN}','js-direct')` }
];

const candidates = dedupe(
  (Array.isArray(input.candidateUrls) ? input.candidateUrls : [])
    .map((raw) => stripFragment(raw, baseUrl))
    .filter(Boolean)
).slice(0, maxUrls);
if (!candidates.some((c) => c === stripFragment(baseUrl.href, baseUrl))) {
  candidates.unshift(stripFragment(baseUrl.href, baseUrl));
}

const findings = new Map();
const fires = [];
let currentToken = null;
let tokenCounter = 0;

let browser;
try {
  browser = await playwright.chromium.launch({ headless: true });
  const context = await browser.newContext({
    ignoreHTTPSErrors: true,
    extraHTTPHeaders: extraHeaders,
    userAgent: "RuleScan/0.1 dom-xss-probe"
  });
  if (cookies.length > 0) {
    await context.addCookies(cookies);
  }
  await blockOutOfScopeRequests(context, baseUrl);

  // Reached only by executing JS. '__dialog__' is attributed to whatever
  // attempt is currently under test (attempts run strictly sequentially).
  await context.exposeFunction("__chaosFired", (token, sink) => {
    fires.push({ token: token === "__dialog__" ? currentToken : token, sink });
  });
  // Native alert/confirm/prompt/print as an extra confirmation path for
  // payloads that pop a dialog instead of calling the hook directly.
  await context.addInitScript(() => {
    for (const name of ["alert", "confirm", "prompt", "print"]) {
      try {
        window[name] = () => {
          try {
            window.__chaosFired("__dialog__", `dialog:${name}`);
          } catch {
            /* ignore */
          }
        };
      } catch {
        /* ignore */
      }
    }
  });

  if (input.login) {
    const loginOk = await performLogin(context, baseUrl, input.login, timeoutMs);
    if (!loginOk) {
      warnings.push("Browser login did not complete clearly; continuing with available session state.");
    }
  }

  let budgetExhausted = false;
  outer: for (const candidate of candidates) {
    let candidateUrl;
    try {
      candidateUrl = new URL(candidate);
    } catch {
      continue;
    }

    // Sources to probe: the fragment (highest value — server never sees it),
    // then each existing query parameter (best-effort with remaining budget).
    const sources = [{ kind: "fragment" }];
    for (const key of candidateUrl.searchParams.keys()) {
      if (!sources.some((s) => s.param === key)) sources.push({ kind: "query", param: key });
    }

    for (const source of sources) {
      for (const template of payloadTemplates) {
        if (Date.now() >= deadline) {
          budgetExhausted = true;
          break outer;
        }
        const token = `chaosdom${tokenCounter++}`;
        const payload = template.value.replace("{TOKEN}", token);
        const targetHref = buildInjectedUrl(candidateUrl, source, payload);
        if (!targetHref) continue;

        const sourceLabel = source.kind === "fragment" ? "fragment" : `query:${source.param}`;
        await runAttempt(context, targetHref, token, deadline);

        if (fires.some((f) => f.token === token)) {
          const fire = fires.find((f) => f.token === token);
          const key = `${candidate}|${sourceLabel}`;
          if (!findings.has(key)) {
            // fire.sink is what the executing payload reported; only append it
            // when it adds information beyond the payload's own sink label
            // (e.g. a native dialog fired instead of the hook).
            const sink =
              fire.sink && fire.sink !== template.sink
                ? `${template.sink} (${fire.sink})`
                : template.sink;
            findings.set(key, { url: candidate, source: sourceLabel, sink, payload });
          }
        }
      }
    }
  }
  if (budgetExhausted) {
    warnings.push("DOM XSS probe stopped early: time budget exhausted before all candidates were tested.");
  }
} catch (error) {
  warnings.push(`DOM XSS probe failed: ${sample(error.message ?? String(error), 180)}`);
} finally {
  if (browser) {
    await browser.close().catch(() => {});
  }
}

finish({
  findings: Array.from(findings.values()),
  warnings: dedupe(warnings).slice(0, 5)
});

async function runAttempt(context, href, token, deadline) {
  currentToken = token;
  const page = await context.newPage();
  page.on("dialog", (dialog) => {
    fires.push({ token, sink: "dialog-native" });
    dialog.dismiss().catch(() => {});
  });
  try {
    await page.goto(href, {
      waitUntil: "domcontentloaded",
      timeout: Math.min(4000, remainingMs(deadline))
    });
    await settlePage(page, deadline);
  } catch (error) {
    // A navigation error (e.g. javascript: URI) doesn't mean no execution —
    // the hook fire (if any) was already recorded. Swallow.
    void error;
  } finally {
    await page.close().catch(() => {});
  }
}

function buildInjectedUrl(candidateUrl, source, payload) {
  try {
    if (source.kind === "fragment") {
      // Concatenate raw (not via URL, which would re-encode) so the app sees
      // the payload in location.hash whether or not it decodeURIComponent()s.
      return `${candidateUrl.href}#${payload}`;
    }
    const clone = new URL(candidateUrl.href);
    clone.searchParams.set(source.param, payload);
    return clone.href;
  } catch {
    return null;
  }
}

function stripFragment(raw, base) {
  try {
    const url = new URL(raw, base);
    if (!["http:", "https:"].includes(url.protocol)) return null;
    if (!isSameOrigin(url.href, base)) return null;
    url.hash = "";
    return url.href;
  } catch {
    return null;
  }
}

async function loadPlaywright() {
  for (const packageName of ["playwright", "@playwright/test"]) {
    try {
      const mod = await import(packageName);
      return mod.chromium ? mod : mod.default;
    } catch {
      // Try the next package name.
    }
  }
  return null;
}

async function readStdinJson() {
  const chunks = [];
  for await (const chunk of process.stdin) chunks.push(chunk);
  const raw = Buffer.concat(chunks).toString("utf8").trim();
  if (!raw) return null;
  try {
    return JSON.parse(raw);
  } catch (error) {
    finish({
      findings: [],
      warnings: [`DOM XSS probe received invalid JSON: ${sample(error.message ?? String(error), 160)}`]
    });
  }
}

function finish(payload) {
  process.stdout.write(`${JSON.stringify(payload)}\n`);
  process.exit(0);
}

async function blockOutOfScopeRequests(context, baseUrl) {
  await context.route("**/*", async (route) => {
    const url = route.request().url();
    if (!isSameOrigin(url, baseUrl)) {
      await route.abort().catch(() => {});
      return;
    }
    await route.continue().catch(() => {});
  });
}

async function performLogin(context, baseUrl, login, timeoutMs) {
  const loginUrl = new URL(login.loginUrl, baseUrl).href;
  if (!isSameOrigin(loginUrl, baseUrl)) return false;

  const page = await context.newPage();
  try {
    await page.goto(loginUrl, { waitUntil: "domcontentloaded", timeout: timeoutMs });
    await page.evaluate((config) => {
      const setField = (name, value) => {
        if (!name) return;
        const selector = `[name="${CSS.escape(name)}"]`;
        const element = document.querySelector(selector);
        if (element) {
          element.value = value;
          element.dispatchEvent(new Event("input", { bubbles: true }));
          element.dispatchEvent(new Event("change", { bubbles: true }));
        }
      };

      for (const [name, value] of Object.entries(config.extraFields ?? {})) {
        setField(name, value);
      }
      setField(config.usernameField || "username", config.username || "");
      setField(config.passwordField || "password", config.password || "");

      const usernameEl = document.querySelector(`[name="${CSS.escape(config.usernameField || "username")}"]`);
      const passwordEl = document.querySelector(`[name="${CSS.escape(config.passwordField || "password")}"]`);
      const form = usernameEl?.closest("form") ?? passwordEl?.closest("form") ?? document.querySelector("form");
      if (form) {
        form.requestSubmit ? form.requestSubmit() : form.submit();
      }
    }, login);

    await Promise.race([
      page.waitForLoadState("networkidle", { timeout: Math.min(timeoutMs, 8000) }).catch(() => {}),
      page.waitForTimeout(Math.min(timeoutMs, 3000))
    ]);

    if (login.successUrl) {
      const successUrl = new URL(login.successUrl, baseUrl).href;
      if (isSameOrigin(successUrl, baseUrl)) {
        await page.goto(successUrl, { waitUntil: "domcontentloaded", timeout: timeoutMs }).catch(() => {});
      }
    }

    const body = (await page.textContent("body").catch(() => ""))?.toLowerCase() ?? "";
    if (login.failureText && body.includes(String(login.failureText).toLowerCase())) return false;
    if (login.successText) return body.includes(String(login.successText).toLowerCase());
    return true;
  } catch {
    return false;
  } finally {
    await page.close().catch(() => {});
  }
}

async function settlePage(page, deadline) {
  const settle = Math.min(2500, remainingMs(deadline));
  if (settle <= 0) return;
  await page.waitForLoadState("networkidle", { timeout: settle }).catch(() => {});
  await page.waitForTimeout(Math.min(400, remainingMs(deadline))).catch(() => {});
}

function splitBrowserAuthHeaders(headers, baseUrl) {
  const extraHeaders = {};
  const cookies = [];

  for (const [name, rawValue] of Object.entries(headers)) {
    const value = String(rawValue ?? "").trim();
    if (!name || !value) continue;
    if (name.toLowerCase() === "cookie") {
      for (const pair of value.split(";")) {
        const [cookieName, ...rest] = pair.trim().split("=");
        const cookieValue = rest.join("=");
        if (!cookieName) continue;
        cookies.push({
          name: cookieName.trim(),
          value: cookieValue,
          url: `${baseUrl.protocol}//${baseUrl.host}/`
        });
      }
    } else {
      extraHeaders[name] = value;
    }
  }

  return { extraHeaders, cookies };
}

function isSameOrigin(raw, baseUrl) {
  try {
    const url = new URL(raw);
    return (
      url.protocol === baseUrl.protocol &&
      url.hostname === baseUrl.hostname &&
      effectivePort(url) === effectivePort(baseUrl)
    );
  } catch {
    return false;
  }
}

function effectivePort(url) {
  if (url.port) return url.port;
  return url.protocol === "https:" ? "443" : "80";
}

function remainingMs(deadline) {
  return Math.max(1, deadline - Date.now());
}

function clampNumber(value, min, max, fallback) {
  const numeric = Number(value);
  if (!Number.isFinite(numeric)) return fallback;
  return Math.min(max, Math.max(min, Math.trunc(numeric)));
}

function dedupe(values) {
  return Array.from(new Set(values));
}

function sample(value, maxChars) {
  const clean = String(value).replace(/[\r\n\t]+/g, " ");
  return clean.length > maxChars ? `${clean.slice(0, maxChars)}...` : clean;
}
