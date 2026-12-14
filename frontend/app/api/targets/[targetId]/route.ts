import { NextRequest } from "next/server";
import { forwardAuthed } from "@/lib/backend";

type Params = { params: Promise<{ targetId: string }> };

async function forward(request: NextRequest, { params }: Params) {
  const { targetId } = await params;
  return forwardAuthed(request, `/api/targets/${encodeURIComponent(targetId)}`);
}

export { forward as GET, forward as PATCH, forward as DELETE };
