import { NextResponse } from "next/server";
import { COOKIE_NAME } from "@/lib/auth";

const COOKIE_SECURE =
  process.env.RULESCAN_COOKIE_SECURE?.toLowerCase() === "true" ||
  (process.env.RULESCAN_COOKIE_SECURE === undefined && process.env.NODE_ENV === "production");

export async function POST() {
  const response = NextResponse.json({ ok: true });
  response.cookies.set(COOKIE_NAME, "", {
    httpOnly: true,
    secure: COOKIE_SECURE,
    sameSite: "strict",
    path: "/",
    maxAge: 0,
  });
  return response;
}
