#!/usr/bin/env node

// Runtime signals prober. Renders each candidate URL in headless Chromium and
// captures three things a real browser session sees that a plain HTTP crawl
// never does: console output, the ACTUAL values written to localStorage /
// sessionStorage (not just a guess from JS source text), and same-origin
// XHR/fetch JSON response bodies made while the page loads. Each captured
// text chunk is handed back to Rust, which runs the existing sensitive-data
// pattern check against it -- this script only captures, it doesn't judge.
//
// Exists because the passive secret/JWT-storage checks only ever saw crawled
// HTML (or, after the JS-bundle fix, static JS source text) -- never what
// the app actually does once JS runs: console.log of a token, a JWT written
// to storage via a runtime value the static-text heuristic can't see, or an
// API response containing more fields than the UI renders (the classic
// "check the Network tab" finding). Shares the auth/launch/same-origin
// harness with scripts/dom-xss-probe.mjs (intentionally duplicated, not
// shared, to avoid touching that proven script).

const input = await readStdinJson();
if (!input?.target) {
  finish({ signals: [], warnings: ["Runtime signals probe requires a target URL in stdin JSON."] });
}
const warnings = [];

const playwright = await loadPlaywright();
if (!playwright) {
  finish({
    signals: [],
    warnings: ["Playwright is not installed; install it and Chromium to enable runtime signal capture."]
  });
}

const baseUrl = new URL(input.target);
const maxUrls = clampNumber(input.maxUrls, 1, 50, 8);
const timeoutMs = clampNumber(input.timeoutMs, 5000, 180000, 45000);
const deadline = Date.now() + timeoutMs;
const MAX_SIGNALS = 200;
const MAX_TEXT_CHARS = 4000;
const MAX_NETWORK_BODIES_PER_PAGE = 20;

const { extraHeaders, cookies } = splitBrowserAuthHeaders(input.customHeaders ?? {}, baseUrl);

const candidates = dedupe(
  (Array.isArray(input.candidateUrls) ? input.candidateUrls : [])
    .map((raw) => stripFragment(raw, baseUrl))
    .filter(Boolean)
).slice(0, maxUrls);
if (!candidates.some((c) => c === stripFragment(baseUrl.href, baseUrl))) {
  candidates.unshift(stripFragment(baseUrl.href, baseUrl));
}

const signals = [];

let browser;
try {
  browser = await playwright.chromium.launch({ headless: true });
  const context = await browser.newContext({
    ignoreHTTPSErrors: true,
    extraHTTPHeaders: extraHeaders,
    userAgent: "RuleScan/0.1 runtime-signals-probe"
  });
  if (cookies.length > 0) {
    await context.addCookies(cookies);
  }
  await blockOutOfScopeRequests(context, baseUrl);

  if (input.login) {
    const loginOk = await performLogin(context, baseUrl, input.login, timeoutMs);
    if (!loginOk) {
      warnings.push("Browser login did not complete clearly; continuing with available session state.");
    }
  }

  let budgetExhausted = false;
  for (const candidate of candidates) {
    if (Date.now() >= deadline) {
      budgetExhausted = true;
      break;
    }
    if (signals.length >= MAX_SIGNALS) break;
    await probePage(context, candidate, deadline);
  }
  if (budgetExhausted) {
    warnings.push("Runtime signals probe stopped early: time budget exhausted before all candidates were tested.");
  }
} catch (error) {
  warnings.push(`Runtime signals probe failed: ${sample(error.message ?? String(error), 180)}`);
} finally {
  if (browser) {
    await browser.close().catch(() => {});
  }
}

finish({
  signals: signals.slice(0, MAX_SIGNALS),
  warnings: dedupe(warnings).slice(0, 5)
});

async function probePage(context, href, deadline) {
  const page = await context.newPage();
  let networkBodiesThisPage = 0;

  page.on("console", (msg) => {
    const text = safeText(msg.text());
    if (text) {
      signals.push({ url: href, kind: "console", location: `console.${msg.type()}`, text });
    }
  });

  page.on("response", async (response) => {
    try {
      if (networkBodiesThisPage >= MAX_NETWORK_BODIES_PER_PAGE) return;
      const request = response.request();
      const resourceType = request.resourceType();
      if (resourceType !== "xhr" && resourceType !== "fetch") return;
      if (!isSameOrigin(response.url(), baseUrl)) return;
      const contentType = response.headers()["content-type"] ?? "";
      if (!contentType.includes("json") && !contentType.includes("text")) return;
      const body = await response.text().catch(() => "");
      const text = safeText(body);
      if (text) {
        networkBodiesThisPage++;
        signals.push({ url: response.url(), kind: "network", location: response.url(), text });
      }
    } catch {
      /* best-effort; a body read failure just means that response is skipped */
    }
  });

  try {
    await page.goto(href, {
      waitUntil: "domcontentloaded",
      timeout: Math.min(8000, remainingMs(deadline))
    });
    await settlePage(page, deadline);

    const storage = await page
      .evaluate(() => {
        const dump = (store) => {
          try {
            return Object.fromEntries(Object.entries(store));
          } catch {
            return {};
          }
        };
        try {
          return { local: dump(window.localStorage), session: dump(window.sessionStorage) };
        } catch {
          return { local: {}, session: {} };
        }
      })
      .catch(() => ({ local: {}, session: {} }));

    // Text is the bare value (not "key=value") so Rust's secret/JWT pattern
    // matching runs against exactly what's stored -- the key name is only
    // needed for the `location` label, and mixing it into `text` would
    // break patterns that expect a specific shape (e.g. a JWT regex
    // anchored on the value alone).
    for (const [key, value] of Object.entries(storage.local ?? {})) {
      const text = safeText(value);
      if (text) signals.push({ url: href, kind: "storage", location: `localStorage.${key}`, text });
    }
    for (const [key, value] of Object.entries(storage.session ?? {})) {
      const text = safeText(value);
      if (text) signals.push({ url: href, kind: "storage", location: `sessionStorage.${key}`, text });
    }
  } catch (error) {
    void error;
  } finally {
    await page.close().catch(() => {});
  }
}

function safeText(value) {
  if (!value) return "";
  const clean = String(value).replace(/[\r\n\t]+/g, " ").trim();
  if (!clean) return "";
  return clean.length > MAX_TEXT_CHARS ? clean.slice(0, MAX_TEXT_CHARS) : clean;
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
      signals: [],
      warnings: [`Runtime signals probe received invalid JSON: ${sample(error.message ?? String(error), 160)}`]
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
  const settle = Math.min(3000, remainingMs(deadline));
  if (settle <= 0) return;
  await page.waitForLoadState("networkidle", { timeout: settle }).catch(() => {});
  await page.waitForTimeout(Math.min(500, remainingMs(deadline))).catch(() => {});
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

function sample(value, maxChars) {
  const clean = String(value).replace(/[\r\n\t]+/g, " ");
  return clean.length > maxChars ? `${clean.slice(0, maxChars)}...` : clean;
}
