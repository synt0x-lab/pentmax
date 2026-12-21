// Re-authentication for sensitive actions. The server
// answers such requests with 403 / code "reauthentication_required" unless
// the password and a second factor were confirmed within the last 5
// minutes; the UI then asks for both, confirms them and repeats the request
// once.
import type { ReactNode } from "react";
import { useReauthPrompt } from "../shared/mfa";
import { toProblem } from "../shared/problem";
import { useMFAClient } from "./mfa";

/** The parts of an openapi-fetch result that the guard needs. */
interface FetchResult {
  readonly error?: unknown;
  readonly response: Response;
}

function needsReauthentication(result: FetchResult): boolean {
  return result.response.status === 403 && toProblem(result.response, result.error).code === "reauthentication_required";
}

/**
 * useReauth returns guard, which runs a request and, if the server demands
 * a re-authentication, shows the dialog and repeats the request after a
 * successful confirmation. guard resolves to null if the user cancels.
 * Render dialog somewhere in the page.
 */
export function useReauth(): {
  guard: <R extends FetchResult>(call: () => Promise<R>) => Promise<R | null>;
  dialog: ReactNode;
} {
  const { ask, dialog } = useReauthPrompt(useMFAClient());

  async function guard<R extends FetchResult>(call: () => Promise<R>): Promise<R | null> {
    const first = await call();
    if (!needsReauthentication(first)) {
      return first;
    }
    if (!(await ask())) {
      return null;
    }
    return call();
  }

  return { guard, dialog };
}
