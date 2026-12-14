import { spawnSync } from "node:child_process";
import path from "node:path";
import { fileURLToPath } from "node:url";
import { journey, state } from "./lib.mjs";

const CLI = path.resolve(path.dirname(fileURLToPath(import.meta.url)), "..", "chaos-verify.mjs");
const cli = (...args) => {
  const result = spawnSync(process.execPath, [CLI, ...args, "--run-id", state.runId], { encoding: "utf8" });
  if (result.status !== 0) throw new Error(`${args.join(" ")}: ${result.stderr}`);
  return result.stdout.trim();
};
const sleep = (ms) => new Promise((r) => setTimeout(r, ms));

await journey("worker-recovery", async (ctx) => {
  const { page, step, capture, expect, sql, record } = ctx;
  await ctx.signIn();

  const response = await page.evaluate(async (target) => {
    const res = await fetch("/api/scan-jobs", {
      method: "POST",
      headers: { "content-type": "application/json" },
      body: JSON.stringify({ target, maxPages: 15, activeChecks: false, engine: "rulescan", profile: "custom" })
    });
    return { status: res.status, body: await res.json() };
  }, `${ctx.targetUrl}/slow`);
  expect(response.status < 300 && response.body.scanId, `queue scan: ${JSON.stringify(response)}`);
  const scanId = response.body.scanId;
  step("slow scan queued", { scanId });

  const deadline = Date.now() + 30_000;
  while (sql(`select status from scan_runs where id = '${scanId}'`)[0]?.[0] !== "running") {
    expect(Date.now() < deadline, "worker never claimed the scan");
    await sleep(500);
  }
  await sleep(2500);
  step("worker claimed it", { killed: cli("worker", "kill") });

  await sleep(1000);
  step("replacement worker started", { output: cli("worker", "start") });

  const finished = Date.now() + 120_000;
  let row;
  for (;;) {
    row = sql(`select status, attempt_count, worker_id from scan_runs where id = '${scanId}'`)[0];
    if (["completed", "failed"].includes(row[0])) break;
    expect(Date.now() < finished, `scan stuck in ${row[0]}`);
    await sleep(1000);
  }
  const events = sql(`select phase, message from scan_progress_events where scan_id = '${scanId}' order by created_at`);
  record("db-progress-events", events);
  record("db-scan-run", row);
  expect(row[0] === "completed", `final status ${row[0]}`);
  expect(Number(row[1]) === 2, `attempt_count ${row[1]}`);
  expect(events.some(([, message]) => /requeued for attempt 2/.test(message)), "a requeue event was recorded");
  step("job requeued after the worker died and completed on attempt 2", { status: row[0], attempts: row[1] });

  await page.goto(`${ctx.base}/?scan=${scanId}`);
  await page.getByTitle("Download JSON").and(page.locator(":enabled")).waitFor({ timeout: 30_000 });
  await capture("recovered-scan");
});
