import { createHmac, timingSafeEqual } from "crypto";

const SESSION_SECRET =
  process.env.RULESCAN_SESSION_SECRET ?? "rulescan-dev-secret-change-in-production";
const SESSION_TTL_SECS = 86400 * 7; // 7 days
const ADMIN_USERNAME = process.env.RULESCAN_ADMIN_USERNAME ?? "admin";
const COOKIE_SECURE =
  process.env.RULESCAN_COOKIE_SECURE?.toLowerCase() === "true" ||
  (process.env.RULESCAN_COOKIE_SECURE === undefined && process.env.NODE_ENV === "production");

export const COOKIE_NAME = "rulescan_session";

export interface Session {
  username: string;
  role: "admin";
  exp: number;
}

export const COOKIE_OPTIONS = {
  httpOnly: true,
  secure: COOKIE_SECURE,
  sameSite: "strict" as const,
  path: "/",
  maxAge: SESSION_TTL_SECS,
};

function hmac(value: string): string {
  return createHmac("sha256", SESSION_SECRET).update(value).digest("hex");
}

export function createSessionToken(username = ADMIN_USERNAME): string {
  const exp = Math.floor(Date.now() / 1000) + SESSION_TTL_SECS;
  const payload = `${username}.admin.${exp}`;
  return `${payload}.${hmac(payload)}`;
}

export function getSession(token: string | undefined): Session | null {
  if (!token) return null;
  try {
    const lastDot = token.lastIndexOf(".");
    if (lastDot < 0) return null;
    const payload = token.slice(0, lastDot);
    const sig = token.slice(lastDot + 1);
    const expected = hmac(payload);
    if (sig.length !== expected.length) return null;
    if (!timingSafeEqual(Buffer.from(sig, "hex"), Buffer.from(expected, "hex"))) return null;
    const [username, role, expValue] = payload.split(".");
    const exp = parseInt(expValue ?? "0", 10);
    if (!username || role !== "admin" || Math.floor(Date.now() / 1000) >= exp) return null;
    return { username, role, exp };
  } catch {
    return null;
  }
}

export function verifySessionToken(token: string | undefined): boolean {
  return getSession(token) !== null;
}

export function adminUsername(): string {
  return ADMIN_USERNAME;
}

export function checkPassword(input: string): boolean {
  const adminPassword = process.env.RULESCAN_ADMIN_PASSWORD ?? "";
  if (!adminPassword) return false;
  // Pad to same length to avoid length leak, then compare
  const maxLen = Math.max(input.length, adminPassword.length, 1);
  const a = Buffer.alloc(maxLen);
  const b = Buffer.alloc(maxLen);
  Buffer.from(input).copy(a);
  Buffer.from(adminPassword).copy(b);
  try {
    return timingSafeEqual(a, b) && input === adminPassword;
  } catch {
    return false;
  }
}

export function internalTokenHeader(): Record<string, string> {
  const token = process.env.RULESCAN_INTERNAL_TOKEN;
  if (!token) return {};
  return { "x-rulescan-internal-token": token };
}

export function internalAuditHeaders(token: string | undefined): Record<string, string> {
  const session = getSession(token);
  if (!session) return {};
  return {
    "x-rulescan-actor": session.username,
    "x-rulescan-role": session.role,
  };
}
