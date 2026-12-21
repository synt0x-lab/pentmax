// Portal session helpers. Deliberately separate from the internal ones: the
// portal never imports internal API code.
import { useQuery, useQueryClient } from "@tanstack/react-query";
import { ApiError } from "../shared/api";
import { passwordChangeMessage, toProblem } from "../shared/problem";
import { signInOutcome, type SignInOutcome } from "../shared/SignInForm";
import { api, type PortalSession } from "./api/client";

export const portalSessionQueryKey = ["portal-session"] as const;

/** null means "not signed in" (HTTP 401). */
async function fetchPortalSession(): Promise<PortalSession | null> {
  const { data, response } = await api.GET("/session");
  if (data !== undefined) {
    return data;
  }
  if (response.status === 401) {
    return null;
  }
  throw new ApiError(response.status, response.headers.get("X-Request-ID") ?? undefined);
}

export function usePortalSession() {
  return useQuery({ queryKey: portalSessionQueryKey, queryFn: fetchPortalSession });
}

export function usePortalSessionActions() {
  const queryClient = useQueryClient();
  return {
    signIn: async (email: string, password: string): Promise<SignInOutcome> => {
      const { data, response } = await api.POST("/session", { body: { email, password } });
      const outcome = signInOutcome(response.status);
      if (outcome === "ok" && data !== undefined) {
        queryClient.setQueryData(portalSessionQueryKey, data);
      }
      return outcome;
    },
    /** Changes the own password; see the internal session hook. */
    changePassword: async (currentPassword: string, newPassword: string): Promise<string | null> => {
      const { data, error, response } = await api.PUT("/session/password", {
        body: { current_password: currentPassword, new_password: newPassword },
      });
      if (data !== undefined) {
        queryClient.setQueryData(portalSessionQueryKey, data);
        return null;
      }
      if (response.status === 401) {
        queryClient.setQueryData(portalSessionQueryKey, null);
      }
      return passwordChangeMessage(toProblem(response, error));
    },
    signOut: async (): Promise<void> => {
      try {
        await api.DELETE("/session");
      } finally {
        queryClient.removeQueries({ predicate: (q) => q.queryKey[0] !== portalSessionQueryKey[0] });
        queryClient.setQueryData(portalSessionQueryKey, null);
      }
    },
  };
}
