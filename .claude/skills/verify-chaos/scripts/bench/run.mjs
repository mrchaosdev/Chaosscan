// Scores scanner accuracy against the safe and vuln bench apps on the current run.
// Every non-info finding on the safe app is a false positive; info findings are listed as notes. Every EXPECTED rule missing on the
// vuln app is a miss. A timed-out check makes the run incomplete, so it counts as an error.
// Writes <evidence>/bench/<stamp>.json and exits 1 on any error, timeout, FP or miss.
import { spawn } from "node:child_process";
import fs from "node:fs";
import net from "node:net";
import path from "node:path";
import { fileURLToPath } from "node:url";
import { EXPECTED } from "./vuln-app.mjs";

const HERE = path.dirname(fileURLToPath(import.meta.url));
const state = JSON.parse(fs.readFileSync(process.env.CHAOS_VERIFY_STATE, "utf8"));
const headers = { "content-type": "application/json", "x-rulescan-internal-token": state.secrets.internalToken };
const repeats = Number(process.env.BENCH_REPEATS ?? 1);

const freePort = () =>
  new Promise((resolve) => {
    const s = net.createServer();
    s.listen(0, "127.0.0.1", () => {
      const { port } = s.address();
      s.close(() => resolve(port));
    });
  });

async function startApp(file) {
  const port = await freePort();
  const child = spawn(process.execPath, [path.join(HERE, file)], { env: { ...process.env, PORT: String(port) }, stdio: "ignore" });
  for (let i = 0; i < 50; i++) {
    try {
      await fetch(`http://127.0.0.1:${port}/`);
      return { child, url: `http://127.0.0.1:${port}/` };
    } catch {
      await new Promise((r) => setTimeout(r, 100));
    }
  }
  child.kill();
  throw new Error(`${file} did not start`);
}

async function scan(target, login) {
  const body = { target, maxPages: 40, activeChecks: true, authorized: true, engine: "rulescan", profile: "custom", ...(login ? { login } : {}) };
  const queued = await (await fetch(`${state.urls.backend}/api/scan-jobs`, { method: "POST", headers, body: JSON.stringify(body) })).json();
  if (!queued.scanId) throw new Error(`queue failed: ${JSON.stringify(queued)}`);
  for (;;) {
    const s = await (await fetch(`${state.urls.backend}/api/scans/${queued.scanId}`, { headers })).json();
    if (["completed", "failed", "canceled"].includes(s.status)) return s;
    await new Promise((r) => setTimeout(r, 1000));
  }
}

const brief = (f) => ({ rule: f.id, severity: f.severity, url: f.url, parameter: f.parameter, evidence: String(f.evidence ?? "").slice(0, 240) });

const runs = [];
for (let i = 0; i < repeats; i++) {
  const safe = await startApp("safe-app.mjs");
  const vuln = await startApp("vuln-app.mjs");
  try {
    const [safeScan, vulnScan] = await Promise.all([
      scan(safe.url),
      scan(vuln.url, { loginUrl: "/login", username: "alice", password: "hunter2", successUrl: "/account" })
    ]);
    const found = new Set(vulnScan.findings.map((f) => f.id));
    runs.push({
      errors: [safeScan, vulnScan].filter((s) => s.status !== "completed").map((s) => `${s.targetUrl}: ${s.status} ${s.errorMessage ?? ""}`),
      timeouts: [safeScan, vulnScan].flatMap((s) =>
        (s.progressLog ?? []).filter((e) => /timed out/.test(e.message)).map((e) => `${s === safeScan ? "safe" : "vuln"}: ${e.message}`)
      ),
      work: { safePages: safeScan.pagesSeen, vulnPages: vulnScan.pagesSeen, safeFindings: safeScan.findings.length, vulnFindings: vulnScan.findings.length },
      falsePositives: safeScan.findings.filter((f) => f.severity !== "info").map(brief),
      safeNotes: safeScan.findings.filter((f) => f.severity === "info").map(brief),
      misses: EXPECTED.filter((rule) => !found.has(rule)),
      vulnFindings: vulnScan.findings.map(brief)
    });
  } finally {
    safe.child.kill();
    vuln.child.kill();
  }
}

const out = path.join(state.evidenceDir, "bench");
fs.mkdirSync(out, { recursive: true });
const file = path.join(out, `${new Date().toISOString().replace(/[:.]/g, "-")}.json`);
fs.writeFileSync(file, JSON.stringify({ gitRevision: state.gitRevision, expected: EXPECTED, runs }, null, 2));

for (const [i, r] of runs.entries()) {
  console.log(`run ${i + 1}: errors=${r.errors.length} timeouts=${r.timeouts.length} pages safe/vuln=${r.work.safePages}/${r.work.vulnPages} false_positives=${r.falsePositives.length} misses=${r.misses.length}/${EXPECTED.length}`);
  for (const e of r.errors) console.log(`  ERROR ${e}`);
  for (const t of r.timeouts) console.log(`  TIMEOUT ${t}`);
  for (const f of r.falsePositives) console.log(`  FP   ${f.severity.padEnd(8)} ${f.rule.padEnd(32)} ${f.url}`);
  for (const f of r.safeNotes) console.log(`  note ${f.severity.padEnd(8)} ${f.rule.padEnd(32)} ${f.url}`);
  for (const m of r.misses) console.log(`  MISS ${m}`);
}
console.log(`details: ${file}`);
process.exitCode = runs.some((r) => r.errors.length || r.timeouts.length || r.falsePositives.length || r.misses.length) ? 1 : 0;
