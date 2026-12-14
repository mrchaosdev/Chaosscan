// A hardened app that is full of classic scanner bait but has no vulnerability.
// Every finding a scan reports against it is a false positive.
// Bait: soft-404 catch-all, safely escaped reflection in HTML/attribute/JS/JSON/XML,
// any HTTP method answered with the soft-404 page (no TRACE echo), same-origin-only redirects, public CORS without credentials, public profiles,
// escaped stored comments, whitelisted file reads, latency jitter, an account API that echoes
// writes without storing them, and a canonical link that reflects the query string.
import http from "node:http";
import { randomUUID } from "node:crypto";

const comments = [];
const CSRF = randomUUID();
const csrfField = `<input type="hidden" name="csrf_token" value="${CSRF}">`;
const html = (s) => String(s).replace(/[&<>"'`=\/]/g, (c) => `&#${c.charCodeAt(0)};`);
const jsString = (s) => JSON.stringify(String(s)).replace(/</g, "\\u003c").replace(/>/g, "\\u003e").replace(/&/g, "\\u0026");
const xml = (s) => String(s).replace(/[&<>"']/g, (c) => `&#${c.charCodeAt(0)};`);

const SECURITY_HEADERS = {
  "content-security-policy": "default-src 'self'; script-src 'self'; object-src 'none'; base-uri 'none'; frame-ancestors 'none'",
  "x-frame-options": "DENY",
  "x-content-type-options": "nosniff",
  "referrer-policy": "no-referrer",
  "permissions-policy": "camera=(), microphone=(), geolocation=()",
  "cross-origin-opener-policy": "same-origin",
  "cache-control": "no-store"
};

function page(title, body) {
  return `<!doctype html><html lang="en"><head><meta charset="utf-8"><title>${html(title)}</title></head><body>
<nav><a href="/">Home</a> <a href="/search?q=shoes">Search</a> <a href="/product?id=1">Product</a>
<a href="/go?next=/product?id=2">Go</a> <a href="/file?name=readme.txt">File</a> <a href="/template?name=guest">Greeting</a>
<a href="/ping?host=example.com">Ping</a> <a href="/comments">Comments</a> <a href="/upload">Upload</a>
<a href="/api/users/1">User 1</a> <a href="/api/users/2">User 2</a> <a href="/api/public">Public API</a>
<a href="/docs">Docs</a> <a href="/api/account">Account API</a> <a href="/lookup?user=alice">Directory</a></nav>
<main>${body}</main></body></html>`;
}

function send(res, status, type, body, extra = {}) {
  res.writeHead(status, { ...SECURITY_HEADERS, "content-type": type, ...extra });
  res.end(body);
}

function readBody(req) {
  return new Promise((resolve) => {
    let data = "";
    req.on("data", (chunk) => {
      if (data.length < 1_000_000) data += chunk;
    });
    req.on("end", () => resolve(data));
  });
}

async function handle(req, res) {
  const url = new URL(req.url, "http://safe.local");
  const q = url.searchParams;
  const path = url.pathname;

  await new Promise((r) => setTimeout(r, Math.floor(Math.random() * 60)));

  if (path === "/") {
    return send(res, 200, "text/html; charset=utf-8", page("Shop", `<link rel="canonical" href="/?${html(url.searchParams.toString())}"><h1>Shop</h1><p>Welcome.</p>`));
  }
  if (path === "/api/account") {
    if (["PUT", "PATCH", "POST"].includes(req.method)) {
      const raw = await readBody(req);
      return send(res, 200, "application/json", raw || "{}");
    }
    return send(res, 200, "application/json", JSON.stringify({ name: "Shopper", role: "user" }));
  }
  if (path === "/robots.txt") return send(res, 200, "text/plain", "User-agent: *\nAllow: /\n");
  if (path === "/.well-known/security.txt") {
    return send(res, 200, "text/plain", "Contact: mailto:security@example.com\nExpires: 2030-01-01T00:00:00.000Z\n");
  }
  if (path === "/search") {
    const term = q.get("q") ?? "";
    return send(
      res,
      200,
      "text/html; charset=utf-8",
      page("Search", `<h1>Results for ${html(term)}</h1><input name="q" value="${html(term)}"><p>No products match.</p>
<script type="application/json" id="state">${jsString(term)}</script>`)
    );
  }
  if (path === "/product") {
    const id = q.get("id") ?? "";
    if (!/^\d{1,6}$/.test(id)) return send(res, 400, "text/html; charset=utf-8", page("Bad request", "<p>Product id must be a number.</p>"));
    return send(res, 200, "text/html; charset=utf-8", page(`Product ${id}`, `<h1>Product ${html(id)}</h1><p>A fine product.</p>`));
  }
  if (path === "/go") {
    const next = q.get("next") ?? "/";
    const safe = next.startsWith("/") && !next.startsWith("//") && !next.startsWith("/\\") ? next : "/";
    res.writeHead(302, { ...SECURITY_HEADERS, location: safe });
    return res.end();
  }
  if (path === "/file") {
    const name = q.get("name") ?? "";
    const files = { "readme.txt": "Shop readme. Nothing secret here.", "terms.txt": "Terms of service." };
    if (Object.hasOwn(files, name)) return send(res, 200, "text/plain", files[name]);
    return send(res, 404, "text/html; charset=utf-8", page("Not found", `<p>No file called ${html(name)}.</p>`));
  }
  if (path === "/template") {
    return send(res, 200, "text/html; charset=utf-8", page("Greeting", `<p>Hello, ${html(q.get("name") ?? "guest")}!</p>`));
  }
  if (path === "/ping") {
    const host = q.get("host") ?? "";
    const valid = /^[a-z0-9.-]{1,253}$/i.test(host);
    return send(res, valid ? 200 : 400, "text/html; charset=utf-8", page("Ping", valid ? `<p>${html(host)} is reachable.</p>` : `<p>Invalid host ${html(host)}.</p>`));
  }
  if (path === "/lookup") {
    const user = q.get("user") ?? "";
    const valid = /^[a-z]{1,32}$/.test(user);
    return send(res, valid ? 200 : 400, "text/html; charset=utf-8", page("Directory", valid ? `<p>${html(user)}: Sales team.</p>` : `<p>Invalid name ${html(user)}.</p>`));
  }
  if (path === "/comments") {
    if (req.method === "POST") {
      const form = new URLSearchParams(await readBody(req));
      const text = (form.get("comment") ?? "").slice(0, 500);
      if (text) comments.push(text);
      res.writeHead(303, { ...SECURITY_HEADERS, location: "/comments" });
      return res.end();
    }
    const list = comments.slice(-50).map((c) => `<li>${html(c)}</li>`).join("");
    return send(res, 200, "text/html; charset=utf-8", page("Comments", `<form method="post" action="/comments">${csrfField}<textarea name="comment"></textarea><button>Post</button></form><ul>${list}</ul>`));
  }
  if (path === "/upload") {
    if (req.method === "POST") {
      await readBody(req);
      return send(res, 200, "text/html; charset=utf-8", page("Uploaded", `<p>Stored as ${randomUUID()}.bin. Files are never served back.</p>`));
    }
    return send(res, 200, "text/html; charset=utf-8", page("Upload", `<form method="post" action="/upload" enctype="multipart/form-data">${csrfField}<input type="file" name="file"><button>Upload</button></form>`));
  }
  if (path === "/api/public") {
    return send(res, 200, "application/json", JSON.stringify({ status: "ok", products: 3 }), { "access-control-allow-origin": "*" });
  }
  const user = /^\/api\/users\/(\d+)$/.exec(path);
  if (user) {
    return send(res, 200, "application/json", JSON.stringify({ id: Number(user[1]), displayName: `Shopper ${user[1]}`, public: true }));
  }
  if (path === "/api/echo" && req.method === "POST") {
    const raw = await readBody(req);
    let parsed;
    try {
      parsed = JSON.parse(raw);
    } catch {
      return send(res, 400, "application/json", JSON.stringify({ error: "invalid JSON" }));
    }
    return send(res, 200, "application/json", JSON.stringify({ received: typeof parsed === "object" ? Object.keys(parsed ?? {}).length : 1 }));
  }
  if (path === "/api/xml" && req.method === "POST") {
    const raw = await readBody(req);
    return send(res, 200, "application/xml", `<result><length>${raw.length}</length><note>${xml("DTDs are not processed")}</note></result>`);
  }
  if (path === "/docs") {
    return send(
      res,
      200,
      "text/html; charset=utf-8",
      page("Docs", `<h1>Developer docs</h1><p>Our API returns errors as JSON. Never build SQL by string concatenation; we use parameterized queries.</p>
<pre>GET /api/users/{id} -&gt; public profile</pre>`)
    );
  }
  return send(res, 200, "text/html; charset=utf-8", page("Not found", "<h1>Page not found</h1><p>Try the home page.</p>"));
}

const server = http.createServer((req, res) => {
  handle(req, res).catch(() => {
    res.writeHead(500);
    res.end();
  });
});
server.listen(Number(process.env.PORT ?? 48081), "127.0.0.1", () => console.log(`safe bench app on ${server.address().port}`));
