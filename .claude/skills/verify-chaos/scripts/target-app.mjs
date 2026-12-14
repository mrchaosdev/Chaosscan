// Login-protected scan target for verification runs. Accounts: alice/hunter2, bob/swordfish.
// /account needs a session cookie; /api/me needs header x-api-key: k-123; /__stats counts authenticated hits.
import http from "node:http";

const sessions = new Map();
let authedHits = 0;

const server = http.createServer((req, res) => {
  const url = new URL(req.url, "http://localhost");
  const cookie = req.headers.cookie ?? "";
  const sid = /sid=([a-z0-9]+)/.exec(cookie)?.[1];
  const user = sid ? sessions.get(sid) : undefined;
  if (user) authedHits++;

  if (url.pathname === "/__stats") {
    res.writeHead(200, { "content-type": "application/json" });
    return res.end(JSON.stringify({ authedHits, sessions: sessions.size }));
  }
  if (url.pathname === "/login" && req.method === "GET") {
    res.writeHead(200, { "content-type": "text/html" });
    return res.end(`<html><body><form method="post" action="/login">
      <input type="hidden" name="csrf_token" value="t0k3n">
      <input name="username"><input type="password" name="password">
      <button>Sign in</button></form></body></html>`);
  }
  if (url.pathname === "/login" && req.method === "POST") {
    let body = "";
    req.on("data", (chunk) => (body += chunk));
    req.on("end", () => {
      const form = new URLSearchParams(body);
      const ok =
        form.get("csrf_token") === "t0k3n" &&
        ((form.get("username") === "alice" && form.get("password") === "hunter2") ||
          (form.get("username") === "bob" && form.get("password") === "swordfish"));
      if (!ok) {
        res.writeHead(200, { "content-type": "text/html" });
        return res.end("<p>Invalid password</p>");
      }
      const id = Math.random().toString(36).slice(2);
      sessions.set(id, form.get("username"));
      res.writeHead(302, { location: "/account", "set-cookie": `sid=${id}; Path=/; HttpOnly` });
      res.end();
    });
    return;
  }
  if (url.pathname === "/account") {
    if (!user) {
      res.writeHead(302, { location: "/login" });
      return res.end();
    }
    res.writeHead(200, { "content-type": "text/html" });
    return res.end(`<html><head><title>Account</title></head><body>Hello ${user}
      <a href="/account/orders">Orders</a> <a href="/logout">Sign out</a></body></html>`);
  }
  const slow = /^\/slow(?:\/(\d+))?$/.exec(url.pathname);
  if (slow) {
    const n = Number(slow[1] ?? 0);
    setTimeout(() => {
      res.writeHead(200, { "content-type": "text/html" });
      res.end(`<html><head><title>Slow ${n}</title></head><body><a href="/slow/${n + 1}">next</a></body></html>`);
    }, 1500);
    return;
  }
  if (url.pathname === "/api/me") {
    const auth = req.headers["x-api-key"];
    if (auth !== "k-123") {
      res.writeHead(401, { "content-type": "application/json" });
      return res.end('{"error":"unauthorized"}');
    }
    res.writeHead(200, { "content-type": "application/json" });
    return res.end('{"user":"api"}');
  }
  res.writeHead(200, { "content-type": "text/html" });
  res.end(`<html><head><title>Home</title></head><body><a href="/login">Login</a> <a href="/about">About</a></body></html>`);
});

server.listen(Number(process.env.PORT ?? 48080), "127.0.0.1", () => {
  console.log(`target app on ${server.address().port}`);
});
