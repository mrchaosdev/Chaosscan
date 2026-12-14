import { spawnSync } from "node:child_process";
import fs from "node:fs";
import path from "node:path";
import { createRequire } from "node:module";
import { fileURLToPath } from "node:url";

const SCRIPTS = path.resolve(path.dirname(fileURLToPath(import.meta.url)), "..");
const REPO = path.resolve(SCRIPTS, "../../../..");
const { chromium } = createRequire(path.join(REPO, "package.json"))("playwright");

export const state = JSON.parse(fs.readFileSync(process.env.CHAOS_VERIFY_STATE ?? fail("run journeys through `chaos-verify.mjs journey <name>`"), "utf8"));

function fail(message) {
  throw new Error(message);
}

async function launchBrowser() {
  const channels = [process.env.CHAOS_BROWSER_CHANNEL, undefined, "msedge", "chrome"].filter((c, i, all) => all.indexOf(c) === i);
  const errors = [];
  for (const channel of channels) {
    try {
      return await chromium.launch(channel ? { channel } : {});
    } catch (error) {
      errors.push(`${channel ?? "bundled chromium"}: ${error.message.split("\n")[0]}`);
    }
  }
  throw new Error(`no browser could start:\n${errors.join("\n")}`);
}

export async function journey(feature, body) {
  const dir = path.join(state.evidenceDir, feature);
  fs.mkdirSync(dir, { recursive: true });
  const steps = [];
  const browser = await launchBrowser();
  const page = await browser.newPage({ viewport: { width: 1440, height: 900 } });
  const pageErrors = [];
  page.on("pageerror", (error) => pageErrors.push(error.message));
  page.setDefaultTimeout(15_000);

  const ctx = {
    page,
    base: state.urls.frontend,
    targetUrl: state.urls.target,
    step(name, detail = {}) {
      steps.push({ step: name, at: new Date().toISOString(), ...detail });
      console.log(`  ok  ${name}${Object.keys(detail).length ? ` ${JSON.stringify(detail)}` : ""}`);
    },
    async capture(name) {
      await page.screenshot({ path: path.join(dir, `${name}.png`), fullPage: true });
      fs.writeFileSync(path.join(dir, `${name}.aria.txt`), await page.locator("body").ariaSnapshot());
    },
    record(name, value) {
      fs.writeFileSync(path.join(dir, `${name}.json`), JSON.stringify(value, null, 2));
    },
    sql(query) {
      const result = spawnSync(process.execPath, [path.join(SCRIPTS, "chaos-verify.mjs"), "sql", query, "--run-id", state.runId], { encoding: "utf8" });
      if (result.status !== 0) throw new Error(`sql failed: ${result.stderr}`);
      return result.stdout.trim().split(/\r?\n/).slice(1).map((line) => line.split(" | "));
    },
    async targetStats() {
      return (await fetch(`${state.urls.target}/__stats`)).json();
    },
    expect(condition, message) {
      if (!condition) throw new Error(`expectation failed: ${message}`);
    },
    async signIn() {
      await page.goto(`${state.urls.frontend}/login`);
      await page.getByLabel("Username").fill("admin");
      await page.getByLabel("Password").fill(state.secrets.adminPassword);
      await page.getByRole("button", { name: /sign in/i }).click();
      await page.waitForURL((url) => !url.pathname.startsWith("/login"));
    },
    async choose(selectLabel, optionName) {
      await page.getByRole("button", { name: selectLabel, exact: true }).click();
      await page.getByRole("option", { name: optionName }).click();
    }
  };

  console.log(`journey ${feature} (run ${state.runId})`);
  let ok = false;
  try {
    await body(ctx);
    ok = true;
  } catch (error) {
    steps.push({ step: "FAILED", error: error.message });
    console.error(`  FAIL ${error.message}`);
    await ctx.capture("failure").catch(() => {});
  } finally {
    fs.writeFileSync(path.join(dir, "steps.json"), JSON.stringify({ feature, runId: state.runId, gitRevision: state.gitRevision, ok, pageErrors, steps }, null, 2));
    await browser.close();
  }
  console.log(`${ok ? "PASS" : "FAIL"} ${feature}. Evidence: ${dir}`);
  process.exitCode = ok ? 0 : 1;
}

export async function ensureProfile(ctx, { name, password }) {
  const { page } = ctx;
  await page.goto(`${ctx.base}/profiles`);
  await page.getByRole("heading", { name: "Auth Profiles" }).waitFor();
  if (await page.locator(".registryRow", { hasText: name }).count()) return;
  await page.getByTitle("New auth profile").click();
  await page.getByLabel("Name", { exact: true }).fill(name);
  await page.getByText("Sign in with a login form").click();
  await page.getByLabel("Login URL").fill("/login");
  await page.getByLabel("Username", { exact: true }).fill("alice");
  await page.getByLabel("Password", { exact: true }).fill(password);
  await page.getByLabel("Success URL").fill("/account");
  await page.getByRole("button", { name: "Save profile" }).click();
  await page.locator(".registryRow", { hasText: name }).waitFor();
}
