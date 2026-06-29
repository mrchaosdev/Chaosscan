import { NextRequest, NextResponse } from "next/server";
import { COOKIE_NAME, internalAuditHeaders, internalTokenHeader, verifySessionToken } from "@/lib/auth";

const backendUrl = process.env.RULESCAN_BACKEND_URL ?? "http://127.0.0.1:5177";

export async function PATCH(
  request: NextRequest,
  { params }: { params: Promise<{ scanId: string; findingId: string }> }
) {
  const token = request.cookies.get(COOKIE_NAME)?.value;
  if (!verifySessionToken(token)) {
    return NextResponse.json({ error: "Unauthorized" }, { status: 401 });
  }
  const { scanId, findingId } = await params;
  const response = await fetch(`${backendUrl}/api/scans/${scanId}/findings/${findingId}`, {
    method: "PATCH",
    headers: {
      "content-type": request.headers.get("content-type") ?? "application/json",
      ...internalTokenHeader(),
      ...internalAuditHeaders(token),
    },
    body: await request.text(),
    cache: "no-store",
  });
  const payload = await response.text();
  return new NextResponse(payload, {
    status: response.status,
    headers: { "content-type": response.headers.get("content-type") ?? "application/json" },
  });
}
