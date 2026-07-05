import { NextRequest, NextResponse } from "next/server";
import { COOKIE_NAME, internalTokenHeader, verifySessionToken } from "@/lib/auth";
import { proxyBackend } from "@/lib/backend";

export async function GET(
  request: NextRequest,
  { params }: { params: Promise<{ scanId: string }> }
) {
  if (!verifySessionToken(request.cookies.get(COOKIE_NAME)?.value)) {
    return NextResponse.json({ error: "Unauthorized" }, { status: 401 });
  }
  const { scanId } = await params;
  return proxyBackend(`/api/scans/${scanId}/report.md`, {
    headers: { ...internalTokenHeader() },
    fallbackContentType: "text/markdown",
  });
}
