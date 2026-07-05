import { NextResponse } from "next/server";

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
