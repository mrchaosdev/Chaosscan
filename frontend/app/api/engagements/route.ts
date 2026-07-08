import { NextRequest, NextResponse } from "next/server";
import { COOKIE_NAME, internalTokenHeader, verifySessionToken } from "@/lib/auth";
import { proxyBackend } from "@/lib/backend";

export async function GET(request: NextRequest) {
  if (!verifySessionToken(request.cookies.get(COOKIE_NAME)?.value)) {
    return NextResponse.json({ error: "Unauthorized" }, { status: 401 });
  }
  const search = request.nextUrl.searchParams.toString();
  return proxyBackend(`/api/engagements${search ? `?${search}` : ""}`, {
    headers: { ...internalTokenHeader() },
  });
}
