// The password reset client of the internal application.
import { useQuery } from "@tanstack/react-query";
import type { PasswordResetClient } from "../shared/PasswordReset";
import { api } from "./api/client";

export const passwordResetClient: PasswordResetClient = {
  async available() {
    const { data } = await api.GET("/password-reset");
    return data?.available ?? false;
  },
  async request(email) {
    const { response } = await api.POST("/password-reset", { body: { email } });
    return response.status;
  },
  async confirm(token, password) {
    const { response, error } = await api.POST("/password-reset/confirm", { body: { token, password } });
    return { response, body: error };
  },
};

/** Whether self-service reset is possible; false while unknown or on error. */
export function usePasswordResetAvailable(): boolean {
  const q = useQuery({
    queryKey: ["password-reset"],
    queryFn: () => passwordResetClient.available(),
    staleTime: 5 * 60_000,
  });
  return q.data === true;
}