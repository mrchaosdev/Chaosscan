import { NextRequest } from "next/server";
import { forwardAuthed } from "@/lib/backend";

export async function GET(request: NextRequest) {
  return forwardAuthed(request, "/api/credential-profiles");
}

export async function POST(request: NextRequest) {
  return forwardAuthed(request, "/api/credential-profiles");
}
