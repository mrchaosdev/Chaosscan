import { NextResponse } from "next/server";
import { internalTokenHeader } from "@/lib/auth";

const backendUrl = process.env.RULESCAN_BACKEND_URL ?? "http://127.0.0.1:5177";

export async function GET() {
  const response = await fetch(`${backendUrl}/api/health`, {
    headers: { ...internalTokenHeader() },
    cache: "no-store",
  });
  const payload = await response.text();
  return new NextResponse(payload, {
    status: response.status,
    headers: { "content-type": response.headers.get("content-type") ?? "application/json" },
  });
}
