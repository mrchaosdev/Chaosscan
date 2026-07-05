import { internalTokenHeader } from "@/lib/auth";
import { proxyBackend } from "@/lib/backend";

export async function GET() {
  return proxyBackend("/api/health", {
    headers: { ...internalTokenHeader() },
  });
}
