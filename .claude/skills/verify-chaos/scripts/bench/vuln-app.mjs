// An app with one real, provable vulnerability per route. Recall bench for the scanner.
// Shell, PHP and file reads are emulated in-process: nothing is executed on the host.
// Accounts alice/hunter2 and bob/swordfish. EXPECTED lists the rule each route must trigger.
import http from "node:http";

export const EXPECTED = [
  "RS-ACTIVE-CMD-INJECT",
  "RS-ACTIVE-FILE-UPLOAD",
  "RS-ACTIVE-IDOR",
  "RS-ACTIVE-XSS-REFLECT",
  "RS-ACTIVE-RATE-LIMIT",
  "RS-ACTIVE-TRACE",
  "RS-ACTIVE-CORS-REFLECT",
  "RS-ACTIVE-SQL-ERROR",
  "RS-ACTIVE-OPEN-REDIRECT",
  "RS-ACTIVE-PATH-TRAVERSAL",
  "RS-ACTIVE-FILES-ENV",
  "RS-ACTIVE-MASS-ASSIGN"
];

const sessions = new Map();
const uploads = new Map();
const profiles = { alice: { name: "Alice", role: "user" }, bob: { name: "Bob", role: "user" } };
const orders = { 1: { owner: "alice", item: "Laptop" }, 2: { owner: "bob", item: "Phone" } };

function fakeShell(command) {
  const out = [];
  for (const part of command.split(/;|\|\||&&|\||\n/).slice(1)) {
    const m = /^\s*echo\s+(.*)$/.exec(part);
    if (!m) continue;
    let word = m[1].trim();
    word = word.replace(/\$\(\((\d+)\s*([*+-])\s*(\d+)\)\)/g, (_, a, op, b) => String(op === "*" ? a * b : op === "+" ? +a + +b : a - b));
    word = word.replace(/''|""/g, "").replace(/^['"]|['"]$/g, "");
    out.push(word);
  }
  return out.join("\n");
}

function fakePhp(source) {
  const m = /<\?php\s+echo\s+(.+?);\s*\?>/.exec(source);
  if (!m) return source;
  return m[1]
    .split(".")
    .map((part) => {
      const literal = /^\s*'([^']*)'\s*$/.exec(part);
      if (literal) return literal[1];
      const product = /^\s*\((\d+)\*(\d+)\)\s*$/.exec(part);
      return product ? String(product[1] * product[2]) : "";
    })
    .join("");
}

function readBody(req) {
  return new Promise((resolve) => {
    let data = "";
    req.on("data", (chunk) => (data += chunk));
    req.on("end", () => resolve(data));
  });
}

const nav = `<nav><a href="/">Home</a> <a href="/search?q=shoes">Search</a> <a href="/ping?host=example.com">Ping</a>
<a href="/item?id=1">Item</a> <a href="/go?next=/item?id=1">Go</a> <a href="/file?name=readme.txt">File</a>
<a href="/upload">Upload</a> <a href="/greet?name=guest">Greet</a> <a href="/login">Login</a> <a href="/api/orders/1">My order</a> <a href="/api/profile">Profile API</a> <a href="/api/me">Me</a></nav>`;
const page = (body) => `<!doctype html><html><head><title>Vuln shop</title></head><body>${nav}<main>${body}</main></body></html>`;

async function handle(req, res) {
  const url = new URL(req.url, "http://vuln.local");
  const q = url.searchParams;
  const path = url.pathname;
  const sid = /vsid=([a-z0-9]+)/.exec(req.headers.cookie ?? "")?.[1];
  const user = sid ? sessions.get(sid) : undefined;
  const htmlOk = (body, status = 200) => {
    res.writeHead(status, { "content-type": "text/html; charset=utf-8" });
    res.end(page(body));
  };

  if (req.method === "TRACE") {
    const echo = `${req.method} ${req.url} HTTP/1.1\r\n${Object.entries(req.headers).map(([k, v]) => `${k}: ${v}`).join("\r\n")}\r\n\r\n`;
    res.writeHead(200, { "content-type": "message/http" });
    return res.end(echo);
  }
  if (path === "/") return htmlOk("<h1>Vuln shop</h1>");
  if (path === "/.env") {
    res.writeHead(200, { "content-type": "text/plain" });
    return res.end("APP_ENV=production\nDB_HOST=db.internal\nDB_PASSWORD=s3cr3t-prod-pass\nAWS_SECRET_ACCESS_KEY=wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY\n");
  }
  if (path === "/search") return htmlOk(`<h1>Results for ${q.get("q") ?? ""}</h1><script>var term = '${q.get("q") ?? ""}';</script>`);
  if (path === "/greet") {
    const name = (q.get("name") ?? "").replace(/</g, "&lt;").replace(/>/g, "&gt;");
    return htmlOk(`<p>Welcome back.</p><script>var visitor = '${name}'; document.title = visitor;</script>`);
  }
  if (path === "/ping") {
    const host = q.get("host") ?? "";
    return htmlOk(`<pre>PING ${host.split(/[;|&\n]/)[0].replace(/</g, "&lt;")}\n${fakeShell(host)}</pre>`);
  }
  if (path === "/item") {
    const id = q.get("id") ?? "";
    if (/['"]/.test(id)) {
      return htmlOk(`<p>Database error: You have an error in your SQL syntax; check the manual that corresponds to your MySQL server version for the right syntax to use near '${id.replace(/</g, "&lt;")}' at line 1</p>`, 500);
    }
    return htmlOk(`<p>Item ${Number(id) || 0}</p>`);
  }
  if (path === "/go") {
    res.writeHead(302, { location: q.get("next") ?? "/" });
    return res.end();
  }
  if (path === "/file") {
    const name = q.get("name") ?? "";
    if (/(\.\.[\/\\])+.*etc[\/\\]passwd/.test(name)) {
      res.writeHead(200, { "content-type": "text/plain" });
      return res.end("root:x:0:0:root:/root:/bin/bash\ndaemon:x:1:1:daemon:/usr/sbin:/usr/sbin/nologin\n");
    }
    res.writeHead(name === "readme.txt" ? 200 : 404, { "content-type": "text/plain" });
    return res.end(name === "readme.txt" ? "readme" : "not found");
  }
  if (path === "/upload") {
    if (req.method === "POST") {
      const raw = await readBody(req);
      const name = /filename="([^"]+)"/.exec(raw)?.[1] ?? "upload.bin";
      const content = raw.split(/\r?\n\r?\n/).slice(1).join("\n\n").split(/\r?\n--/)[0];
      uploads.set(name, content);
      return htmlOk(`<p>Uploaded to <a href="/uploads/${name}">/uploads/${name}</a></p>`);
    }
    return htmlOk(`<form method="post" action="/upload" enctype="multipart/form-data"><input type="file" name="file"><button>Upload</button></form>`);
  }
  const uploaded = /^\/uploads\/(.+)$/.exec(path);
  if (uploaded && uploads.has(decodeURIComponent(uploaded[1]))) {
    const name = decodeURIComponent(uploaded[1]);
    res.writeHead(200, { "content-type": "text/html" });
    return res.end(name.endsWith(".php") ? fakePhp(uploads.get(name)) : uploads.get(name));
  }
  if (path === "/login" && req.method === "POST") {
    const form = new URLSearchParams(await readBody(req));
    const ok = (form.get("username") === "alice" && form.get("password") === "hunter2") || (form.get("username") === "bob" && form.get("password") === "swordfish");
    if (!ok) return htmlOk("<p>Invalid password</p>");
    const id = Math.random().toString(36).slice(2);
    sessions.set(id, form.get("username"));
    res.writeHead(302, { location: "/account", "set-cookie": `vsid=${id}; Path=/; HttpOnly` });
    return res.end();
  }
  if (path === "/login") {
    return htmlOk(`<form method="post" action="/login"><input name="username"><input type="password" name="password"><button>Sign in</button></form>`);
  }
  if (path === "/account") {
    if (!user) {
      res.writeHead(302, { location: "/login" });
      return res.end();
    }
    return htmlOk(`<p>Hello ${user}</p><a href="/api/orders/1">Order 1</a> <a href="/logout">Sign out</a>`);
  }
  const order = /^\/api\/orders\/(\d+)$/.exec(path);
  if (order) {
    if (!user) {
      res.writeHead(401, { "content-type": "application/json" });
      return res.end('{"error":"login required"}');
    }
    const found = orders[order[1]];
    res.writeHead(found ? 200 : 404, { "content-type": "application/json" });
    return res.end(JSON.stringify(found ? { id: Number(order[1]), ...found } : { error: "not found" }));
  }
  if (path === "/api/me") {
    if (!user) {
      res.writeHead(401, { "content-type": "application/json" });
      return res.end('{"error":"login required"}');
    }
    if (["PUT", "PATCH", "POST"].includes(req.method)) {
      try {
        Object.assign(profiles[user], JSON.parse(await readBody(req)));
      } catch {}
    }
    res.writeHead(200, { "content-type": "application/json" });
    return res.end(JSON.stringify(profiles[user]));
  }
  if (path === "/api/profile") {
    const origin = req.headers.origin;
    res.writeHead(200, {
      "content-type": "application/json",
      ...(origin ? { "access-control-allow-origin": origin, "access-control-allow-credentials": "true" } : {})
    });
    return res.end(JSON.stringify({ user: user ?? null, email: user ? `${user}@example.com` : null }));
  }
  res.writeHead(404, { "content-type": "text/html" });
  res.end(page("<p>Not found</p>"));
}

if (process.argv[1] && import.meta.url.endsWith(process.argv[1].replace(/\\/g, "/").split("/").pop())) {
  const server = http.createServer((req, res) => handle(req, res).catch(() => res.end()));
  server.listen(Number(process.env.PORT ?? 48082), "127.0.0.1", () => console.log(`vuln bench app on ${server.address().port}`));
}
