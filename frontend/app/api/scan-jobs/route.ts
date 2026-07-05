import { NextRequest, NextResponse } from "next/server";
import { COOKIE_NAME, internalAuditHeaders, internalTokenHeader, verifySessionToken } from "@/lib/auth";
import { proxyBackend } from "@/lib/backend";

export async function POST(request: NextRequest) {
  const token = request.cookies.get(COOKIE_NAME)?.value;
  if (!verifySessionToken(token)) {
    return NextResponse.json({ error: "Unauthorized" }, { status: 401 });
  }
  const body = await request.text();
  return proxyBackend("/api/scan-jobs", {
    method: "POST",
    headers: {
      "content-type": request.headers.get("content-type") ?? "application/json",
      ...internalTokenHeader(),
      ...internalAuditHeaders(token),
    },
    body,
  });
}
