import { NextRequest, NextResponse } from "next/server";
import { COOKIE_NAME, internalTokenHeader, verifySessionToken } from "@/lib/auth";

const backendUrl = process.env.RULESCAN_BACKEND_URL ?? "http://127.0.0.1:5177";

export async function GET(
  request: NextRequest,
  { params }: { params: Promise<{ scanId: string }> }
) {
  if (!verifySessionToken(request.cookies.get(COOKIE_NAME)?.value)) {
    return NextResponse.json({ error: "Unauthorized" }, { status: 401 });
  }
  const { scanId } = await params;
  const response = await fetch(`${backendUrl}/api/scans/${scanId}/report.md`, {
    headers: { ...internalTokenHeader() },
    cache: "no-store",
  });
  const payload = await response.text();
  return new NextResponse(payload, {
    status: response.status,
    headers: { "content-type": response.headers.get("content-type") ?? "text/markdown" },
  });
}
