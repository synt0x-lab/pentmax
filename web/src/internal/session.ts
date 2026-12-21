import { useQuery, useQueryClient } from "@tanstack/react-query";
import { ApiError } from "../shared/api";
import { passwordChangeMessage, toProblem } from "../shared/problem";
import { signInOutcome, type SignInOutcome } from "../shared/SignInForm";
import { api, type Session } from "./api/client";

export const sessionQueryKey = ["session"] as const;

/** null means "not signed in" (HTTP 401). */
async function fetchSession(): Promise<Session | null> {
  const { data, response } = await api.GET("/session");
  if (data !== undefined) {
    return data;
  }
  if (response.status === 401) {
    return null;
  }
  throw new ApiError(response.status, response.headers.get("X-Request-ID") ?? undefined);
}

export function useSession() {
  return useQuery({ queryKey: sessionQueryKey, queryFn: fetchSession });
}

/** Sign-in and sign-out actions that keep the cached session in sync. */
export function useSessionActions() {
  const queryClient = useQueryClient();
  return {
    signIn: async (email: string, password: string): Promise<SignInOutcome> => {
      const { data, response } = await api.POST("/session", { body: { email, password } });
      const outcome = signInOutcome(response.status);
      if (outcome === "ok" && data !== undefined) {
        queryClient.setQueryData(sessionQueryKey, data);
      }
      return outcome;
    },
    /**
     * Changes the own password. On success the server revokes every session
     * and sets a new (full) session cookie; resolves to an error message or
     * null.
     */
    changePassword: async (currentPassword: string, newPassword: string): Promise<string | null> => {
      const { data, error, response } = await api.PUT("/session/password", {
        body: { current_password: currentPassword, new_password: newPassword },
      });
      if (data !== undefined) {
        queryClient.setQueryData(sessionQueryKey, data);
        return null;
      }
      if (response.status === 401) {
        queryClient.setQueryData(sessionQueryKey, null);
      }
      return passwordChangeMessage(toProblem(response, error));
    },
    signOut: async (): Promise<void> => {
      try {
        await api.DELETE("/session");
      } finally {
        // Drop every cached response of the previous user.
        queryClient.removeQueries({ predicate: (q) => q.queryKey[0] !== sessionQueryKey[0] });
        queryClient.setQueryData(sessionQueryKey, null);
      }
    },
  };
}
