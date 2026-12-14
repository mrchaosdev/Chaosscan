import { NextRequest, NextResponse } from "next/server";
import { COOKIE_NAME, internalAuditHeaders, internalTokenHeader, verifySessionToken } from "@/lib/auth";

const backendUrl = process.env.RULESCAN_BACKEND_URL ?? "http://127.0.0.1:5177";

type ProxyBackendOptions = RequestInit & {
  fallbackContentType?: string;
};

export async function proxyBackend(path: string, options: ProxyBackendOptions = {}) {
  const { fallbackContentType = "application/json", ...fetchOptions } = options;

  try {
    const response = await fetch(`${backendUrl}${path}`, {
      ...fetchOptions,
      cache: "no-store",
    });
    // Null-body statuses must be rebuilt without a body: `new Response("",
    // { status: 204 })` throws, which the catch below would misreport as
    // the backend being down.
    if (response.status === 204 || response.status === 304) {
      return new NextResponse(null, { status: response.status });
    }
    const payload = await response.text();

    return new NextResponse(payload, {
      status: response.status,
      headers: {
        "content-type": response.headers.get("content-type") ?? fallbackContentType,
      },
    });
  } catch (error) {
    const message = error instanceof Error ? error.message : "unknown backend error";
    console.warn(`Chaos backend unavailable: ${message}`);

    if (!fallbackContentType.includes("json")) {
      return new NextResponse("Chaos backend is unavailable. Try again in a moment.", {
        status: 503,
        headers: {
          "content-type": fallbackContentType,
          "retry-after": "5",
        },
      });
    }

    return NextResponse.json(
      {
        error: "Backend unavailable",
        message: "Chaos backend is unavailable. Try again in a moment.",
      },
      {
        status: 503,
        headers: {
          "retry-after": "5",
        },
      }
    );
  }
}

export async function forwardAuthed(request: NextRequest, backendPath: string) {
  const token = request.cookies.get(COOKIE_NAME)?.value;
  if (!verifySessionToken(token)) {
    return NextResponse.json({ error: "Unauthorized" }, { status: 401 });
  }
  const method = request.method.toUpperCase();
  const hasBody = method !== "GET" && method !== "HEAD" && method !== "DELETE";
  const search = request.nextUrl.searchParams.toString();
  return proxyBackend(`${backendPath}${search ? `?${search}` : ""}`, {
    method,
    headers: {
      ...(hasBody ? { "content-type": request.headers.get("content-type") ?? "application/json" } : {}),
      ...internalTokenHeader(),
      ...internalAuditHeaders(token),
    },
    body: hasBody ? await request.text() : undefined,
  });
}
