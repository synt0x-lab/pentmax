// Test helpers: a fetch stub with one handler per "METHOD /path".
import { vi } from "vitest";

export type Handler = (req: Request) => Response | Promise<Response>;

export function json(status: number, body: unknown, contentType = "application/json"): Response {
  return new Response(status === 204 ? null : JSON.stringify(body), {
    status,
    headers: { "Content-Type": contentType },
  });
}

/** An RFC 9457 problem response with an optional code and extra members. */
export function problem(status: number, code?: string, extra: Record<string, unknown> = {}): Response {
  return json(status, { type: "about:blank", title: "Error", status, ...(code === undefined ? {} : { code }), ...extra }, "application/problem+json");
}

/**
 * stubApi answers each request with its handler; fallback answers the
 * others (a 404 problem without one).
 */
export function stubApi(handlers: Record<string, Handler>, fallback?: Handler) {
  const fetchMock = vi.fn<(input: Request) => Promise<Response>>(async (req) => {
    const h = handlers[`${req.method} ${new URL(req.url).pathname}`] ?? fallback;
    return h === undefined ? problem(404) : h(req);
  });
  vi.stubGlobal("fetch", fetchMock);
  return fetchMock;
}

/** The parsed JSON bodies of all requests to "METHOD /path". */
export async function bodiesOf(fetchMock: ReturnType<typeof stubApi>, key: string): Promise<unknown[]> {
  const reqs = fetchMock.mock.calls
    .map((c) => c[0])
    .filter((r) => `${r.method} ${new URL(r.url).pathname}` === key);
  return Promise.all(reqs.map((r) => r.clone().json() as Promise<unknown>));
}
