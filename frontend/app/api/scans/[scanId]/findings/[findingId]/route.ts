import { NextRequest, NextResponse } from "next/server";
import { COOKIE_NAME, internalAuditHeaders, internalTokenHeader, verifySessionToken } from "@/lib/auth";
import { proxyBackend } from "@/lib/backend";

export async function PATCH(
  request: NextRequest,
  { params }: { params: Promise<{ scanId: string; findingId: string }> }
) {
  const token = request.cookies.get(COOKIE_NAME)?.value;
  if (!verifySessionToken(token)) {
    return NextResponse.json({ error: "Unauthorized" }, { status: 401 });
  }
  const { scanId, findingId } = await params;
  return proxyBackend(`/api/scans/${scanId}/findings/${findingId}`, {
    method: "PATCH",
    headers: {
      "content-type": request.headers.get("content-type") ?? "application/json",
      ...internalTokenHeader(),
      ...internalAuditHeaders(token),
    },
    body: await request.text(),
  });
}
