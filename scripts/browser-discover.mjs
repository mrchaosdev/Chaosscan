#!/usr/bin/env node

const input = await readStdinJson();
if (!input?.target) {
  finish({
    urls: [],
    forms: [],
    warnings: ["Browser discovery requires a target URL in stdin JSON."]
  });
}
const warnings = [];

const playwright = await loadPlaywright();
if (!playwright) {
  finish({
    urls: [],
    forms: [],
    warnings: [
      "Playwright is not installed; install it and Chromium to enable browser-assisted discovery."
    ]
  });
}

const baseUrl = new URL(input.target);
const maxPages = clampNumber(input.maxPages, 1, 50, 12);
const maxUrls = clampNumber(input.maxUrls, 1, 1000, 180);
const timeoutMs = clampNumber(input.timeoutMs, 5000, 120000, 30000);
const deadline = Date.now() + timeoutMs;
const urls = new Map();
const forms = new Map();
const queued = [baseUrl.href];
const visited = new Set();

const { extraHeaders, cookies } = splitBrowserAuthHeaders(input.customHeaders ?? {}, baseUrl);

let browser;
try {
  browser = await playwright.chromium.launch({
    headless: true
  });
  const context = await browser.newContext({
    ignoreHTTPSErrors: true,
    extraHTTPHeaders: extraHeaders,
    userAgent: "RuleScan/0.1 browser-discovery"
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

  while (queued.length > 0 && visited.size < maxPages && urls.size < maxUrls && Date.now() < deadline) {
    const current = normalizeUrl(queued.shift(), baseUrl);
    if (!current || visited.has(current) || !isSameOrigin(current, baseUrl)) continue;
    visited.add(current);

    const page = await context.newPage();
    page.on("request", (request) => collectUrl(request.url(), "network", urls, baseUrl, maxUrls));
    page.on("response", (response) => collectUrl(response.url(), "response", urls, baseUrl, maxUrls));

    try {
      await page.goto(current, {
        waitUntil: "domcontentloaded",
        timeout: Math.min(timeoutMs, remainingMs(deadline))
      });
      await settlePage(page, deadline);

      const discovered = await collectRenderedSurface(page);
      for (const item of discovered.urls) {
        const normalized = collectUrl(item, "dom", urls, baseUrl, maxUrls);
        if (normalized && queued.length + visited.size < maxPages && !visited.has(normalized)) {
          queued.push(normalized);
        }
      }
      for (const form of discovered.forms) {
        const actionUrl = normalizeUrl(form.actionUrl, baseUrl);
        if (!actionUrl || !isSameOrigin(actionUrl, baseUrl)) continue;
        const key = `${form.method.toUpperCase()} ${actionUrl} ${form.inputNames.join(",")}`;
        if (!forms.has(key)) {
          forms.set(key, {
            actionUrl,
            method: form.method,
            inputNames: form.inputNames
          });
        }
      }
      for (const entry of discovered.performanceUrls) {
        collectUrl(entry, "performance", urls, baseUrl, maxUrls);
      }
    } catch (error) {
      warnings.push(`Browser page skipped: ${sample(error.message ?? String(error), 160)}`);
    } finally {
      await page.close().catch(() => {});
    }
  }
} catch (error) {
  warnings.push(`Browser discovery failed: ${sample(error.message ?? String(error), 180)}`);
} finally {
  if (browser) {
    await browser.close().catch(() => {});
  }
}

finish({
  urls: Array.from(urls.values()),
  forms: Array.from(forms.values()),
  warnings: dedupe(warnings).slice(0, 5)
});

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
      urls: [],
      forms: [],
      warnings: [`Browser discovery received invalid JSON: ${sample(error.message ?? String(error), 160)}`]
    });
  }
}

function finish(payload) {
  process.stdout.write(`${JSON.stringify(payload)}\n`);
  process.exit(0);
}

async function blockOutOfScopeRequests(context, baseUrl) {
  await context.route("**/*", async (route) => {
    const url = normalizeUrl(route.request().url(), baseUrl);
    if (!url || !isSameOrigin(url, baseUrl)) {
      await route.abort().catch(() => {});
      return;
    }
    await route.continue().catch(() => {});
  });
}

async function performLogin(context, baseUrl, login, timeoutMs) {
  const loginUrl = normalizeUrl(login.loginUrl, baseUrl);
  if (!loginUrl || !isSameOrigin(loginUrl, baseUrl)) return false;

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
      const successUrl = normalizeUrl(login.successUrl, baseUrl);
      if (successUrl && isSameOrigin(successUrl, baseUrl)) {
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
  const settle = Math.min(5000, remainingMs(deadline));
  if (settle <= 0) return;
  await page.waitForLoadState("networkidle", { timeout: settle }).catch(() => {});
  await page.waitForTimeout(Math.min(500, remainingMs(deadline))).catch(() => {});
}

async function collectRenderedSurface(page) {
  return page.evaluate(() => {
    const urls = new Set();
    const forms = [];

    for (const anchor of Array.from(document.querySelectorAll("a[href], area[href]"))) {
      if (anchor.href) urls.add(anchor.href);
    }
    for (const link of Array.from(document.querySelectorAll("link[href]"))) {
      if (link.href) urls.add(link.href);
    }

    for (const form of Array.from(document.querySelectorAll("form"))) {
      const inputNames = Array.from(form.querySelectorAll("input[name], select[name], textarea[name], button[name]"))
        .map((input) => input.getAttribute("name")?.trim().toLowerCase())
        .filter(Boolean);
      forms.push({
        actionUrl: form.action || window.location.href,
        method: (form.method || "get").toUpperCase(),
        inputNames: Array.from(new Set(inputNames)).sort()
      });
    }

    urls.add(window.location.href);
    const performanceUrls = performance
      .getEntriesByType("resource")
      .map((entry) => entry.name)
      .filter(Boolean);

    return {
      urls: Array.from(urls),
      forms,
      performanceUrls
    };
  });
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

function collectUrl(raw, source, urls, baseUrl, maxUrls) {
  if (urls.size >= maxUrls) return null;
  const normalized = normalizeUrl(raw, baseUrl);
  if (!normalized || !isSameOrigin(normalized, baseUrl) || isStaticAsset(normalized)) return null;
  if (!urls.has(normalized)) {
    urls.set(normalized, { url: normalized, source });
  }
  return normalized;
}

function normalizeUrl(raw, baseUrl) {
  try {
    const url = new URL(raw, baseUrl);
    if (!["http:", "https:"].includes(url.protocol)) return null;
    url.hash = "";
    url.pathname = url.pathname.replace(/\/{2,}/g, "/");
    const pairs = Array.from(url.searchParams.entries()).sort(([aKey, aVal], [bKey, bVal]) => {
      const keyCompare = aKey.localeCompare(bKey);
      return keyCompare || aVal.localeCompare(bVal);
    });
    url.search = "";
    for (const [key, value] of pairs) {
      url.searchParams.append(key, value);
    }
    return url.href;
  } catch {
    return null;
  }
}

function isSameOrigin(raw, baseUrl) {
  try {
    const url = new URL(raw);
    return url.protocol === baseUrl.protocol && url.hostname === baseUrl.hostname && effectivePort(url) === effectivePort(baseUrl);
  } catch {
    return false;
  }
}

function effectivePort(url) {
  if (url.port) return url.port;
  return url.protocol === "https:" ? "443" : "80";
}

function isStaticAsset(raw) {
  const pathname = new URL(raw).pathname.toLowerCase();
  if (pathname.includes("/_next/static/") || pathname.includes("/static/") || pathname.includes("/assets/")) return true;
  return /\.(?:css|js|mjs|map|png|jpe?g|gif|webp|avif|svg|ico|woff2?|ttf|eot|mp4|webm|mp3|pdf|zip|gz|br)$/i.test(pathname);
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
