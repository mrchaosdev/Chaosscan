import { NextRequest } from "next/server";
import { forwardAuthed } from "@/lib/backend";

export async function POST(
  request: NextRequest,
  { params }: { params: Promise<{ profileId: string }> }
) {
  const { profileId } = await params;
  return forwardAuthed(
    request,
    `/api/credential-profiles/${encodeURIComponent(profileId)}/validate`
  );
}
