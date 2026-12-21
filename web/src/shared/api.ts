// Helpers shared by the generated API clients of both applications. Only
// generic code belongs here: never types or paths of a specific API surface.

/** Absolute base URL for an API surface on the current origin. */
export function apiBaseUrl(surface: "internal" | "portal"): string {
  return new URL(`/api/${surface}`, window.location.origin).href;
}

/**
 * fetch wrapper resolved at call time (so tests can stub globalThis.fetch).
 * Cookies are sent to the same origin only.
 */
export function sameOriginFetch(input: Request): Promise<Response> {
  return globalThis.fetch(new Request(input, { credentials: "same-origin", redirect: "error" }));
}

/**
 * Restores the array type of a response field. openapi-fetch's Readable<T>
 * (openapi-typescript-helpers 0.1.0) matches only mutable arrays, so the
 * readonly arrays of our `--immutable` schemas come out as plain objects
 * with an index signature. The runtime value is the array the schema
 * describes; only the static type is repaired.
 */
export function responseArray<T>(value: { readonly [index: number]: T; readonly length: number }): readonly T[] {
  return value as readonly T[];
}

/** Error thrown for unexpected API responses; carries no response body. */
export class ApiError extends Error {
  readonly status: number;
  readonly requestId: string | undefined;

  constructor(status: number, requestId: string | undefined) {
    super(`API request failed with status ${String(status)}`);
    this.name = "ApiError";
    this.status = status;
    this.requestId = requestId;
  }
}
