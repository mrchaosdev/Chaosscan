import { NextRequest } from "next/server";
import { forwardAuthed } from "@/lib/backend";

export async function POST(
  request: NextRequest,
  { params }: { params: Promise<{ targetId: string }> }
) {
  const { targetId } = await params;
  return forwardAuthed(request, `/api/targets/${encodeURIComponent(targetId)}/scans`);
}
