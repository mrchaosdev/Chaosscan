# RuleScan — Roadmap

## Trạng thái hiện tại (v0.3.0)

**58+ rules** — OWASP Top 10 (2021) + API Security Top 10 ở mức HTTP scanner.

### Stack
- **Backend**: Rust / Axum
- **Worker**: Rust (scan engine)
- **Frontend**: Next.js 14 App Router
- **DB**: PostgreSQL + Redis
- **Infra**: Docker Compose

### Rules đang hoạt động

| Loại | Rules | Check types |
|---|---|---|
| **Passive** | 30+ | Headers, cookies, CORS, mixed content, cache-control, CSRF, errors, secrets, private IP, HTML comments, directory listing, subdomain takeover, permissions-policy |
| **Active** | 28+ | SQL injection, open redirect, file/framework exposure, CORS origin reflect, HTTP method probe, Reflected XSS, Stored XSS, Path traversal/LFI, SSRF, XXE, IDOR, Rate limiting, OS Command injection, SSTI |

---

## Hướng tiếp theo

### 🔴 Ưu tiên cao — mở khóa nhiều nhất

| # | Feature | Lý do |
|---|---|---|
| 1 | **Authenticated scan** | Truyền cookie/Bearer token vào scanner → test toàn bộ behind-login content, IDOR thực sự, privilege escalation |
| 2 | **Callback/OOB server** | Nhận HTTP/DNS ping từ target → xác nhận Blind SSRF, Blind XXE, Blind CMDi (hiện chỉ detect reflected) |
| 3 | **JWT weak signing** | Decode JWT, check `alg:none`, brute-force HS256 weak secret |
| 4 | **GraphQL injection** | Detect `/graphql`, probe introspection leak + query injection |

### 🟡 Security coverage còn thiếu

| # | Feature |
|---|---|
| 5 | **CSP deep analysis** — phát hiện `unsafe-inline`, `unsafe-eval`, wildcard source (`*`) |
| 6 | **CRLF / Header injection** — inject `\r\n` vào header values |
| 7 | **Default credentials** — test `/admin` với `admin:admin`, `admin:password`, `root:root`... |
| 8 | **Sensitive data in API responses** — scan `/api/*` responses cho PII, credentials, keys |
| 9 | **HTTP Request Smuggling** — CL.TE / TE.CL desync |
| 10 | **WebSocket security** — origin check, message injection |

### 🟢 Infrastructure & UX

| # | Feature |
|---|---|
| 11 | **Headless browser** (Playwright) — DOM XSS, SPA crawling, JS-rendered content |
| 12 | **Concurrent crawling** — hiện sequential, parallel tăng 3-5x tốc độ |
| 13 | **PDF / JSON / CSV export** — report cho client |
| 14 | **Live scan progress** qua WebSocket (hiện polling) |
| 15 | **Scan comparison** — diff new vs fixed findings giữa 2 runs |
| 16 | **Scheduled scans** — cron job per client |
| 17 | **Multi-client profiles** — rule config + API key riêng cho từng client |
| 18 | **Email / Webhook notification** — alert khi scan xong |
| 19 | **Dark mode** |
| 20 | **Custom rule editor** — JSON form trong UI để thêm rule mà không cần sửa code |

---

## Kiến trúc cần thay đổi để unlock 🔴

### Authenticated scan
```
UI → nhập Cookie header hoặc Authorization: Bearer xxx
Scanner → gắn header vào mọi HTTP request trong scan session
```

### Callback/OOB server
```
Cần 1 public server (VPS hoặc interactsh.com) nhận:
  - HTTP GET/POST từ target khi probe chạy
  - DNS lookup khi target resolve hostname
Scanner → inject URL của callback server vào payloads
Worker → poll callback server để check nếu có hit
```
Options: tự host (ngrok + simple HTTP server), hoặc dùng [interactsh](https://github.com/projectdiscovery/interactsh)
