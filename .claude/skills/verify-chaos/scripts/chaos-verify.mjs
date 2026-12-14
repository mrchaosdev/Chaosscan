#!/usr/bin/env node
// Launches, inspects and tears down an isolated Chaos stack for verification.
// Usage: node .claude/skills/verify-chaos/scripts/chaos-verify.mjs <command> [args]
//   up [--no-build] [--run-id ID]   throwaway Postgres + backend + worker + frontend + target app
//   doctor                          read-only health check of the current run
//   env                             print the current run's URLs and admin login
//   sql "<query>"                   read-only SQL against the run's database
//   worker kill|start               hard-kill or restart the run's worker
//   journey <name>                  run scripts/journeys/<name>.mjs against the run
//   bench                           score false positives (safe app) and misses (vuln app)
//   down [--run-id ID]              stop everything this run started; evidence is kept
import { spawn, spawnSync } from "node:child_process";
import { randomBytes } from "node:crypto";
import fs from "node:fs";
import net from "node:net";
import os from "node:os";
import path from "node:path";
import { fileURLToPath } from "node:url";

const SCRIPTS = path.dirname(fileURLToPath(import.meta.url));
const REPO = path.resolve(SCRIPTS, "../../../..");
const HOME = path.join(os.tmpdir(), "chaos-verify");
const RUNS = path.join(HOME, "runs");
const EVIDENCE = path.join(HOME, "evidence");
const CURRENT = path.join(HOME, "current");
const WIN = process.platform === "win32";
const EXE = WIN ? ".exe" : "";

const [command, ...rest] = process.argv.slice(2);
const flag = (name) => rest.includes(name);
const option = (name) => {
  const i = rest.indexOf(name);
  return i >= 0 ? rest[i + 1] : undefined;
};

function fail(message) {
  console.error(`chaos-verify: ${message}`);
  process.exit(1);
}

function runIdOrCurrent() {
  const id = option("--run-id") ?? (fs.existsSync(CURRENT) ? fs.readFileSync(CURRENT, "utf8").trim() : "");
  if (!id) fail("no run. Start one with `up`.");
  return id;
}

function loadState(id = runIdOrCurrent()) {
  const file = path.join(RUNS, id, "state.json");
  if (!fs.existsSync(file)) fail(`run ${id} has no state at ${file}`);
  return JSON.parse(fs.readFileSync(file, "utf8"));
}

function saveState(state) {
  fs.writeFileSync(path.join(state.runDir, "state.json"), JSON.stringify(state, null, 2));
}

function freePort() {
  return new Promise((resolve, reject) => {
    const server = net.createServer();
    server.once("error", reject);
    server.listen(0, "127.0.0.1", () => {
      const { port } = server.address();
      server.close(() => resolve(port));
    });
  });
}

function findPgBin() {
  const candidates = [];
  if (process.env.CHAOS_PG_BIN) candidates.push(process.env.CHAOS_PG_BIN);
  const onPath = spawnSync(WIN ? "where" : "which", ["pg_ctl"], { encoding: "utf8" });
  if (onPath.status === 0) candidates.push(path.dirname(onPath.stdout.split(/\r?\n/)[0].trim()));
  for (const root of WIN ? ["C:/Program Files/PostgreSQL"] : ["/usr/lib/postgresql", "/opt/homebrew/opt", "/usr/local/opt"]) {
    if (!fs.existsSync(root)) continue;
    for (const version of fs.readdirSync(root).sort().reverse()) {
      candidates.push(path.join(root, version, "bin"));
    }
  }
  const bin = candidates.find((dir) => fs.existsSync(path.join(dir, `initdb${EXE}`)));
  if (!bin) fail("PostgreSQL binaries not found. Set CHAOS_PG_BIN to the folder holding initdb and pg_ctl.");
  return bin;
}

function must(result, what) {
  if (result.status !== 0) {
    fail(`${what} failed (exit ${result.status})\n${result.stdout ?? ""}${result.stderr ?? ""}`);
  }
  return result;
}

function start(state, name, cmd, args, { cwd = REPO, env = {} } = {}) {
  const log = fs.openSync(path.join(state.runDir, "logs", `${name}.log`), "a");
  const child = spawn(cmd, args, {
    cwd,
    env: { ...process.env, ...env },
    stdio: ["ignore", log, log],
    detached: true,
    windowsHide: true
  });
  child.unref();
  state.processes[name] = { pid: child.pid, cmd: [cmd, ...args].join(" ") };
  saveState(state);
  return child.pid;
}

function alive(pid) {
  try {
    process.kill(pid, 0);
    return true;
  } catch {
    return false;
  }
}

function killTree(pid) {
  if (!pid || !alive(pid)) return;
  if (WIN) {
    spawnSync("taskkill", ["/PID", String(pid), "/T", "/F"], { stdio: "ignore" });
  } else {
    try {
      process.kill(-pid, "SIGKILL");
    } catch {
      process.kill(pid, "SIGKILL");
    }
  }
}

async function waitFor(label, check, { timeoutMs = 180_000, state } = {}) {
  const deadline = Date.now() + timeoutMs;
  let last = "";
  while (Date.now() < deadline) {
    try {
      const result = await check();
      if (result === true) return;
      last = String(result);
    } catch (error) {
      last = error.message;
    }
    await new Promise((r) => setTimeout(r, 1000));
  }
  const hint = state ? ` Logs: ${path.join(state.runDir, "logs")}` : "";
  fail(`${label} not ready after ${timeoutMs / 1000}s: ${last}.${hint}`);
}

async function getJson(url, init) {
  const response = await fetch(url, { ...init, signal: AbortSignal.timeout(5000) });
  const text = await response.text();
  let body;
  try {
    body = JSON.parse(text);
  } catch {
    body = text;
  }
  return { status: response.status, body, headers: response.headers };
}

function stackEnv(state) {
  const scanner = {
    DATABASE_URL: state.databaseUrl,
    RULESCAN_INTERNAL_TOKEN: state.secrets.internalToken,
    RULESCAN_CREDENTIAL_KEY: state.secrets.credentialKey,
    RULESCAN_ALLOW_PRIVATE_TARGETS: "true",
    RULESCAN_WORKER_ENGINES: "rulescan",
    RULESCAN_WORKER_HEARTBEAT_SECS: "2",
    RULESCAN_WORKER_HEARTBEAT_STALE_SECS: "8",
    RULESCAN_JOB_MAX_ATTEMPTS: "3",
    RULESCAN_DOM_XSS: "false",
    RULESCAN_RUNTIME_SIGNALS: "false",
    RULESCAN_BROWSER_DISCOVERY: "false",
    RULESCAN_MAX_SCAN_SECS: "900",
    RULESCAN_ACTIVE_RULE_TIMEOUT_SECS: "120",
    RUST_LOG: "info"
  };
  return {
    backend: { ...scanner, RULESCAN_BIND_ADDR: `127.0.0.1:${state.ports.backend}` },
    worker: scanner,
    frontend: {
      RULESCAN_BACKEND_URL: `http://127.0.0.1:${state.ports.backend}`,
      RULESCAN_INTERNAL_TOKEN: state.secrets.internalToken,
      RULESCAN_ADMIN_USERNAME: "admin",
      RULESCAN_ADMIN_PASSWORD: state.secrets.adminPassword,
      RULESCAN_SESSION_SECRET: state.secrets.sessionSecret,
      RULESCAN_COOKIE_SECURE: "false",
      REDIS_URL: "",
      NODE_ENV: "production"
    }
  };
}

function startWorker(state) {
  return start(state, "worker", path.join(REPO, "worker", "target", "debug", `rulescan-worker${EXE}`), [], {
    env: stackEnv(state).worker
  });
}

async function up() {
  const runId = option("--run-id") ?? `${new Date().toISOString().replace(/[-:T]/g, "").slice(0, 14)}-${randomBytes(2).toString("hex")}`;
  const runDir = path.join(RUNS, runId);
  if (fs.existsSync(runDir)) fail(`run ${runId} already exists`);
  fs.mkdirSync(path.join(runDir, "logs"), { recursive: true });
  const evidenceDir = path.join(EVIDENCE, runId);
  fs.mkdirSync(evidenceDir, { recursive: true });

  const pgBin = findPgBin();
  const ports = {
    postgres: await freePort(),
    backend: await freePort(),
    frontend: await freePort(),
    target: await freePort()
  };
  const state = {
    runId,
    runDir,
    evidenceDir,
    pgBin,
    pgData: path.join(runDir, "pgdata"),
    ports,
    databaseUrl: `postgres://rulescan@127.0.0.1:${ports.postgres}/rulescan`,
    urls: {
      frontend: `http://127.0.0.1:${ports.frontend}`,
      backend: `http://127.0.0.1:${ports.backend}`,
      target: `http://127.0.0.1:${ports.target}`
    },
    secrets: {
      adminPassword: randomBytes(12).toString("hex"),
      sessionSecret: randomBytes(32).toString("hex"),
      internalToken: randomBytes(16).toString("hex"),
      credentialKey: randomBytes(32).toString("hex")
    },
    gitRevision:
      spawnSync("git", ["rev-parse", "--short", "HEAD"], { cwd: REPO, encoding: "utf8" }).stdout.trim() +
      (spawnSync("git", ["status", "--porcelain"], { cwd: REPO, encoding: "utf8" }).stdout.trim() ? "-dirty" : ""),
    startedAt: new Date().toISOString(),
    processes: {}
  };
  saveState(state);
  fs.writeFileSync(CURRENT, runId);
  console.log(`run ${runId}: ${runDir}`);

  if (!flag("--no-build")) {
    console.log("building backend and worker...");
    for (const crate of ["backend", "worker"]) {
      must(spawnSync("cargo", ["build", "--manifest-path", `${crate}/Cargo.toml`], { cwd: REPO, stdio: "inherit" }), `cargo build ${crate}`);
    }
    console.log("building frontend...");
    must(
      spawnSync(process.execPath, ["node_modules/next/dist/bin/next", "build"], { cwd: path.join(REPO, "frontend"), stdio: "inherit" }),
      "next build"
    );
  }
  for (const binary of [`backend/target/debug/rulescan-backend${EXE}`, `worker/target/debug/rulescan-worker${EXE}`, "frontend/.next/BUILD_ID"]) {
    if (!fs.existsSync(path.join(REPO, binary))) fail(`${binary} is missing. Run \`up\` without --no-build.`);
  }

  console.log(`postgres on ${ports.postgres}...`);
  const pg = (tool) => path.join(pgBin, `${tool}${EXE}`);
  must(spawnSync(pg("initdb"), ["-D", state.pgData, "-U", "rulescan", "-A", "trust", "-E", "UTF8", "--no-locale"], { encoding: "utf8" }), "initdb");
  must(
    spawnSync(pg("pg_ctl"), ["start", "-w", "-D", state.pgData, "-l", path.join(runDir, "logs", "postgres.log"), "-o", `-p ${ports.postgres} -h 127.0.0.1`], {
      stdio: "ignore"
    }),
    "pg_ctl start"
  );
  state.postgresStarted = true;
  saveState(state);
  must(spawnSync(pg("createdb"), ["-h", "127.0.0.1", "-p", String(ports.postgres), "-U", "rulescan", "rulescan"], { encoding: "utf8" }), "createdb");

  const env = stackEnv(state);
  start(state, "target", process.execPath, [path.join(SCRIPTS, "target-app.mjs")], { env: { PORT: String(ports.target) } });
  start(state, "backend", path.join(REPO, "backend", "target", "debug", `rulescan-backend${EXE}`), [], { env: env.backend });
  await waitFor(
    "backend",
    async () => {
      const { status, body } = await getJson(`${state.urls.backend}/api/health`);
      return (status === 200 && body.database === "ok") || `status ${status} ${JSON.stringify(body)}`;
    },
    { state }
  );
  startWorker(state);
  start(state, "frontend", process.execPath, ["node_modules/next/dist/bin/next", "start", "-p", String(ports.frontend), "-H", "127.0.0.1"], {
    cwd: path.join(REPO, "frontend"),
    env: env.frontend
  });
  await waitFor("frontend", async () => (await getJson(`${state.urls.frontend}/login`)).status === 200 || "no 200 on /login", { state });
  await waitFor("target app", async () => (await getJson(`${state.urls.target}/__stats`)).status === 200, { state });
  await waitFor(
    "worker",
    () => fs.readFileSync(path.join(runDir, "logs", "worker.log"), "utf8").includes("worker") || "no worker log yet",
    { state, timeoutMs: 30_000 }
  );
  console.log(JSON.stringify({ runId, urls: state.urls, admin: { username: "admin", password: state.secrets.adminPassword }, evidenceDir }, null, 2));
  console.log("ready. Next: doctor");
}

async function login(state) {
  const response = await fetch(`${state.urls.frontend}/api/auth/login`, {
    method: "POST",
    headers: { "content-type": "application/json" },
    body: JSON.stringify({ username: "admin", password: state.secrets.adminPassword }),
    signal: AbortSignal.timeout(5000)
  });
  return { status: response.status, cookie: response.headers.get("set-cookie") ?? "" };
}

async function doctor() {
  const state = loadState();
  const checks = [];
  const check = async (name, fn) => {
    try {
      const detail = await fn();
      checks.push({ name, ok: true, detail });
    } catch (error) {
      checks.push({ name, ok: false, detail: error.message });
    }
  };
  for (const [name, proc] of Object.entries(state.processes)) {
    await check(`process ${name}`, async () => {
      if (!alive(proc.pid)) throw new Error(`pid ${proc.pid} is not running`);
      return `pid ${proc.pid}`;
    });
  }
  await check("postgres", async () => {
    const result = spawnSync(path.join(state.pgBin, `pg_isready${EXE}`), ["-h", "127.0.0.1", "-p", String(state.ports.postgres)], { encoding: "utf8" });
    if (result.status !== 0) throw new Error(result.stdout.trim());
    return result.stdout.trim();
  });
  await check("backend health", async () => {
    const { status, body } = await getJson(`${state.urls.backend}/api/health`);
    if (status !== 200 || body.database !== "ok") throw new Error(`status ${status} ${JSON.stringify(body)}`);
    return { version: body.version, ruleCount: body.ruleCount, queueStats: body.queueStats };
  });
  await check("backend internal token", async () => {
    const { status } = await getJson(`${state.urls.backend}/api/targets`, { headers: { "x-rulescan-internal-token": state.secrets.internalToken } });
    if (status !== 200) throw new Error(`GET /api/targets with this run's token returned ${status}; the port may belong to another backend`);
    return "accepted";
  });
  await check("frontend login", async () => {
    const { status, cookie } = await login(state);
    if (status !== 200 || !cookie) throw new Error(`login returned ${status}`);
    return "admin session issued";
  });
  await check("target app", async () => (await getJson(`${state.urls.target}/__stats`)).body);
  const ok = checks.every((c) => c.ok);
  console.log(JSON.stringify({ runId: state.runId, gitRevision: state.gitRevision, ok, checks }, null, 2));
  process.exitCode = ok ? 0 : 1;
}

function sql() {
  const state = loadState();
  const query = rest.filter((arg, i) => !arg.startsWith("--") && rest[i - 1] !== "--run-id").join(" ");
  if (!query) fail('usage: sql "<query>"');
  const result = spawnSync(
    path.join(state.pgBin, `psql${EXE}`),
    ["-h", "127.0.0.1", "-p", String(state.ports.postgres), "-U", "rulescan", "-d", "rulescan", "-X", "-A", "-F", " | ", "-P", "footer=off", "-c", query],
    { encoding: "utf8", env: { ...process.env, PGOPTIONS: "-c default_transaction_read_only=on" } }
  );
  process.stdout.write(result.stdout);
  process.stderr.write(result.stderr);
  process.exit(result.status ?? 1);
}

function worker() {
  const state = loadState();
  const action = rest[0];
  if (action === "kill") {
    const pid = state.processes.worker?.pid;
    killTree(pid);
    console.log(`killed worker pid ${pid}`);
  } else if (action === "start") {
    if (state.processes.worker && alive(state.processes.worker.pid)) fail(`worker pid ${state.processes.worker.pid} is still running`);
    console.log(`started worker pid ${startWorker(state)}`);
  } else {
    fail("usage: worker kill|start");
  }
}

function journey() {
  const name = rest[0];
  const file = path.join(SCRIPTS, "journeys", `${name}.mjs`);
  if (!name || !fs.existsSync(file)) {
    const known = fs.readdirSync(path.join(SCRIPTS, "journeys")).filter((f) => f !== "lib.mjs").map((f) => f.replace(/\.mjs$/, ""));
    fail(`usage: journey <${known.join("|")}>`);
  }
  const state = loadState();
  const result = spawnSync(process.execPath, [file], {
    cwd: REPO,
    stdio: "inherit",
    env: { ...process.env, CHAOS_VERIFY_STATE: path.join(state.runDir, "state.json") }
  });
  process.exit(result.status ?? 1);
}

function down() {
  const id = runIdOrCurrent();
  const state = loadState(id);
  for (const [name, proc] of Object.entries(state.processes)) {
    killTree(proc.pid);
    console.log(`stopped ${name} (pid ${proc.pid})`);
  }
  if (state.postgresStarted) {
    spawnSync(path.join(state.pgBin, `pg_ctl${EXE}`), ["stop", "-D", state.pgData, "-m", "fast", "-w"], { stdio: "ignore" });
    console.log("stopped postgres");
  }
  const logs = path.join(state.evidenceDir, "logs");
  fs.cpSync(path.join(state.runDir, "logs"), logs, { recursive: true });
  fs.rmSync(state.runDir, { recursive: true, force: true });
  if (fs.existsSync(CURRENT) && fs.readFileSync(CURRENT, "utf8").trim() === id) fs.rmSync(CURRENT);
  console.log(`removed ${state.runDir}. Evidence kept at ${state.evidenceDir}`);
}

function printEnv() {
  const state = loadState();
  console.log(JSON.stringify({ runId: state.runId, urls: state.urls, admin: { username: "admin", password: state.secrets.adminPassword }, evidenceDir: state.evidenceDir, logs: path.join(state.runDir, "logs") }, null, 2));
}

function bench() {
  const state = loadState();
  const result = spawnSync(process.execPath, [path.join(SCRIPTS, "bench", "run.mjs")], {
    cwd: REPO,
    stdio: "inherit",
    env: { ...process.env, CHAOS_VERIFY_STATE: path.join(state.runDir, "state.json") }
  });
  process.exitCode = result.status ?? 1;
}

const commands = { up, doctor, sql, worker, journey, bench, down, env: printEnv };
if (!commands[command]) fail(`unknown command "${command ?? ""}". Commands: ${Object.keys(commands).join(", ")}`);
await commands[command]();
