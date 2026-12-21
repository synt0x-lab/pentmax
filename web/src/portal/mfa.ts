// The MFA endpoints of the portal API for the shared second-factor screens
// (shared/mfa.tsx). Kept apart from the internal one: the portal
// never imports internal API code.
import { useQueryClient } from "@tanstack/react-query";
import { responseArray } from "../shared/api";
import { toOutcome, type MFAClient, type MFAProof } from "../shared/mfa";
import { api, type PortalSession as Session } from "./api/client";
import { portalSessionQueryKey as sessionQueryKey } from "./session";

export function usePortalMFAClient(): MFAClient {
  const queryClient = useQueryClient();

  /** A 401 means the session is gone (e.g. ended by a lockout). */
  function signedOut(response: Response) {
    if (response.status === 401) {
      queryClient.setQueryData(sessionQueryKey, null);
    }
  }

  function enrolment(data: { readonly recovery_codes?: { readonly [i: number]: string; readonly length: number }; readonly session?: Session }) {
    const { session } = data;
    return {
      recoveryCodes: data.recovery_codes === undefined ? [] : responseArray(data.recovery_codes),
      finish: () => {
        if (session !== undefined) {
          queryClient.setQueryData(sessionQueryKey, session);
        }
      },
    };
  }

  return {
    status: async () =>
      toOutcome(await api.GET("/session/mfa"), (d) => ({
        totp: d.totp === undefined ? undefined : { createdAt: d.totp.created_at, lastUsedAt: d.totp.last_used_at },
        securityKeys: responseArray(d.security_keys).map((k) => ({
          id: k.id,
          name: k.name,
          createdAt: k.created_at,
          lastUsedAt: k.last_used_at,
        })),
        recoveryCodesRemaining: d.recovery_codes_remaining,
      })),
    verify: async (proof: MFAProof) => {
      const res = await api.POST("/session/mfa/verify", { body: proof });
      signedOut(res.response);
      if (res.data !== undefined) {
        queryClient.setQueryData(sessionQueryKey, res.data);
      }
      return toOutcome(res, () => null);
    },
    assertionOptions: async () => toOutcome(await api.POST("/session/mfa/webauthn/assertion-options"), (d) => d.options),
    beginTOTP: async () =>
      toOutcome(await api.POST("/session/mfa/totp/setup"), (d) => ({
        secret: d.secret,
        qr: { size: d.qr.size, rows: responseArray(d.qr.rows) },
      })),
    confirmTOTP: async (code: string) => {
      const res = await api.PUT("/session/mfa/totp", { body: { code } });
      signedOut(res.response);
      return toOutcome(res, enrolment);
    },
    registrationOptions: async () =>
      toOutcome(await api.POST("/session/mfa/webauthn/registration-options"), (d) => d.options),
    registerKey: async (name: string, credential: Record<string, unknown>) => {
      const res = await api.POST("/session/mfa/webauthn/credentials", { body: { name, credential } });
      signedOut(res.response);
      return toOutcome(res, enrolment);
    },
    removeTOTP: async () => toOutcome(await api.DELETE("/session/mfa/totp"), () => null),
    removeKey: async (id: string) =>
      toOutcome(await api.DELETE("/session/mfa/webauthn/credentials/{credentialId}", { params: { path: { credentialId: id } } }), () => null),
    newRecoveryCodes: async () => toOutcome(await api.POST("/session/mfa/recovery-codes"), (d) => responseArray(d.recovery_codes)),
    reauthenticate: async (password: string, proof: MFAProof) => {
      const res = await api.POST("/session/reauthenticate", { body: { password, mfa: proof } });
      signedOut(res.response);
      return toOutcome(res, () => null);
    },
  };
}
