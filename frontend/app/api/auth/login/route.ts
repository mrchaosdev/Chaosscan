import { NextRequest, NextResponse } from "next/server";
import { adminUsername, checkPassword, COOKIE_NAME, COOKIE_OPTIONS, createSessionToken } from "@/lib/auth";
import { checkRateLimit, resetRateLimit } from "@/lib/rate-limit";

export async function POST(request: NextRequest) {
  // Extract client IP for rate limiting
  const ip =
    request.headers.get("x-forwarded-for")?.split(",")[0]?.trim() ??
    request.headers.get("x-real-ip") ??
    "unknown";

  const { allowed, retryAfterSecs } = await checkRateLimit(ip);
  if (!allowed) {
    const minutes = Math.ceil(retryAfterSecs / 60);
    return NextResponse.json(
      { error: `Too many failed attempts. Try again in ${minutes} minute(s).` },
      { status: 429, headers: { "Retry-After": String(retryAfterSecs) } }
    );
  }

  let username: string;
  let password: string;
  try {
    const body = await request.json();
    username = String(body.username ?? "");
    password = String(body.password ?? "");
  } catch {
    return NextResponse.json({ error: "Invalid request body" }, { status: 400 });
  }

  if (username !== adminUsername() || !checkPassword(password)) {
    // Constant delay prevents timing oracle attacks
    await new Promise((r) => setTimeout(r, 400));
    return NextResponse.json({ error: "Invalid credentials" }, { status: 401 });
  }

  // Success — clear failed-attempt counter
  await resetRateLimit(ip);

  const token = createSessionToken(username);
  const response = NextResponse.json({ ok: true });
  response.cookies.set(COOKIE_NAME, token, COOKIE_OPTIONS);
  return response;
}
