import { NextRequest } from "next/server";
import { forwardAuthed } from "@/lib/backend";

type Params = { params: Promise<{ profileId: string }> };

async function forward(request: NextRequest, { params }: Params) {
  const { profileId } = await params;
  return forwardAuthed(request, `/api/credential-profiles/${encodeURIComponent(profileId)}`);
}

export { forward as GET, forward as PATCH, forward as DELETE };
