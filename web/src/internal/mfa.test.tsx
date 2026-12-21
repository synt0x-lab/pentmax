import { QueryClient, QueryClientProvider } from "@tanstack/react-query";
import { createMemoryHistory, RouterProvider } from "@tanstack/react-router";
import { fireEvent, render, screen, within } from "@testing-library/react";
import { afterEach, describe, expect, it, vi } from "vitest";
import { bodiesOf, json, problem, stubApi, type Handler } from "../shared/test-api";
import { tokenFallback } from "./test-tokens";
import { createAppRouter } from "./router";

const pete = { id: "0190a5e4-7b1c-7d2e-8f3a-123456789abd", email: "pete@example.test", display_name: "Pete", role: "pentester" };
const full = { user: pete, state: "full", password_change_required: false, has_mfa: true };
const partial = (step: string) => ({ user: pete, state: "partial", pending_step: step, password_change_required: false, has_mfa: step !== "mfa_enrolment" });

function renderAt(path: string, handlers: Record<string, Handler>) {
  const fetchMock = stubApi(handlers, tokenFallback);
  const router = createAppRouter(createMemoryHistory({ initialEntries: [path] }));
  render(
    <QueryClientProvider client={new QueryClient({ defaultOptions: { queries: { retry: false } } })}>
      <RouterProvider router={router} />
    </QueryClientProvider>,
  );
  return fetchMock;
}

/** A software stand-in for the browser's WebAuthn API. */
class FakeCredential {
  readonly id = "Y3JlZA";
  readonly rawId = new Uint8Array([99, 114, 101, 100]).buffer;
  readonly type = "public-key";
  readonly authenticatorAttachment = null;
  readonly response: object;
  constructor(response: object) {
    this.response = response;
  }
  getClientExtensionResults() {
    return {};
  }
}

function stubWebAuthn() {
  const bytes = (...b: number[]) => new Uint8Array(b).buffer;
  vi.stubGlobal("PublicKeyCredential", FakeCredential);
  const get = vi.fn(async () =>
    Promise.resolve(
      new FakeCredential({ clientDataJSON: bytes(1), authenticatorData: bytes(2), signature: bytes(255, 254), userHandle: null }),
    ),
  );
  Object.defineProperty(navigator, "credentials", { value: { get, create: vi.fn() }, configurable: true });
  return get;
}

afterEach(() => {
  vi.unstubAllGlobals();
  Reflect.deleteProperty(navigator, "credentials");
});

describe("second factor after the password", () => {
  it("shows only the verification and completes the sign-in with a code", async () => {
    let attempts = 0;
    const fetchMock = renderAt("/about", {
      "GET /api/internal/session": () => json(200, partial("mfa_verification")),
      "POST /api/internal/session/mfa/verify": () => {
        attempts++;
        return attempts === 1 ? problem(403, "invalid_second_factor") : json(200, full);
      },
    });
    expect(await screen.findByRole("heading", { name: "Two-step verification" })).toBeDefined();
    expect(screen.queryByRole("navigation", { name: "Main" })).toBeNull();

    fireEvent.change(screen.getByLabelText("Authentication code"), { target: { value: "000000" } });
    fireEvent.click(screen.getByRole("button", { name: "Verify" }));
    expect((await screen.findByRole("alert")).textContent).toContain("The code is incorrect");
    expect(screen.getByLabelText<HTMLInputElement>("Authentication code").value).toBe("");

    fireEvent.change(screen.getByLabelText("Authentication code"), { target: { value: " 123456 " } });
    fireEvent.click(screen.getByRole("button", { name: "Verify" }));
    expect(await screen.findByRole("heading", { name: "About Pentmax" })).toBeDefined();
    expect(await bodiesOf(fetchMock, "POST /api/internal/session/mfa/verify")).toEqual([
      { method: "totp", code: "000000" },
      { method: "totp", code: "123456" },
    ]);
  });

  it("accepts a recovery code", async () => {
    const fetchMock = renderAt("/", {
      "GET /api/internal/session": () => json(200, partial("mfa_verification")),
      "POST /api/internal/session/mfa/verify": () => json(200, full),
    });
    await screen.findByRole("heading", { name: "Two-step verification" });
    fireEvent.click(screen.getByRole("button", { name: "Use a recovery code" }));
    fireEvent.change(screen.getByLabelText("Recovery code"), { target: { value: "ABCD-EFGH-JKLM-NPQR" } });
    fireEvent.click(screen.getByRole("button", { name: "Verify" }));
    expect(await screen.findByRole("heading", { name: "Welcome, Pete" })).toBeDefined();
    expect(await bodiesOf(fetchMock, "POST /api/internal/session/mfa/verify")).toEqual([{ method: "recovery_code", code: "ABCD-EFGH-JKLM-NPQR" }]);
  });

  it("verifies a security key", async () => {
    const get = stubWebAuthn();
    const fetchMock = renderAt("/", {
      "GET /api/internal/session": () => json(200, partial("mfa_verification")),
      "POST /api/internal/session/mfa/webauthn/assertion-options": () =>
        json(200, { options: { publicKey: { challenge: "AQID", rpId: "localhost", allowCredentials: [{ type: "public-key", id: "Y3JlZA" }] } } }),
      "POST /api/internal/session/mfa/verify": () => json(200, full),
    });
    await screen.findByRole("heading", { name: "Two-step verification" });
    fireEvent.click(screen.getByRole("button", { name: "Use a security key" }));
    expect(await screen.findByRole("heading", { name: "Welcome, Pete" })).toBeDefined();
    const opts = get.mock.calls[0] as unknown as [{ publicKey: PublicKeyCredentialRequestOptions }];
    expect(new Uint8Array(opts[0].publicKey.challenge as ArrayBuffer)).toEqual(new Uint8Array([1, 2, 3]));
    expect(await bodiesOf(fetchMock, "POST /api/internal/session/mfa/verify")).toEqual([
      {
        method: "webauthn",
        credential: {
          id: "Y3JlZA",
          rawId: "Y3JlZA",
          type: "public-key",
          response: { clientDataJSON: "AQ", authenticatorData: "Ag", signature: "__4" },
          clientExtensionResults: {},
        },
      },
    ]);
  });

  it("returns to the sign-in form when the session ended", async () => {
    renderAt("/", {
      "GET /api/internal/session": () => json(200, partial("mfa_verification")),
      "POST /api/internal/session/mfa/verify": () => problem(401),
    });
    await screen.findByRole("heading", { name: "Two-step verification" });
    fireEvent.change(screen.getByLabelText("Authentication code"), { target: { value: "123456" } });
    fireEvent.click(screen.getByRole("button", { name: "Verify" }));
    expect(await screen.findByRole("heading", { name: "Sign in to Pentmax" })).toBeDefined();
  });
});

describe("set-up of the first factor", () => {
  it("sets up an authenticator app and shows the recovery codes once", async () => {
    const fetchMock = renderAt("/", {
      "GET /api/internal/session": () => json(200, partial("mfa_enrolment")),
      "POST /api/internal/session/mfa/totp/setup": () =>
        json(200, {
          secret: "JBSWY3DPEHPK3PXP",
          uri: "otpauth://totp/x",
          qr: { size: 21, rows: Array.from({ length: 21 }, () => "1".repeat(7) + "0".repeat(14)) },
          expires_at: "2026-11-19T10:10:00Z",
        }),
      "PUT /api/internal/session/mfa/totp": () => json(200, { recovery_codes: ["AAAA-BBBB-CCCC-DDDD", "EEEE-FFFF-GGGG-HHHH"], session: full }),
    });
    expect(await screen.findByRole("heading", { name: "Set up two-step verification" })).toBeDefined();
    fireEvent.click(screen.getByRole("button", { name: "Set up an authenticator app" }));
    expect(await screen.findByRole("img", { name: "QR code for the authenticator app" })).toBeDefined();
    expect(screen.getByLabelText("Setup key").textContent).toBe("JBSW Y3DP EHPK 3PXP");

    fireEvent.change(screen.getByLabelText("Code from the app"), { target: { value: "123456" } });
    fireEvent.click(screen.getByRole("button", { name: "Confirm" }));
    const codes = await screen.findByRole("region", { name: "Recovery codes" });
    expect(within(codes).getAllByRole("listitem").map((li) => li.textContent)).toEqual(["AAAA-BBBB-CCCC-DDDD", "EEEE-FFFF-GGGG-HHHH"]);
    // The full session waits until the codes were acknowledged.
    expect(screen.queryByRole("navigation", { name: "Main" })).toBeNull();
    fireEvent.click(screen.getByRole("button", { name: "I have saved my recovery codes" }));
    expect(await screen.findByRole("heading", { name: "Welcome, Pete" })).toBeDefined();
    expect(await bodiesOf(fetchMock, "PUT /api/internal/session/mfa/totp")).toEqual([{ code: "123456" }]);
  });

  it("explains an expired set-up", async () => {
    renderAt("/", {
      "GET /api/internal/session": () => json(200, partial("mfa_enrolment")),
      "POST /api/internal/session/mfa/totp/setup": () =>
        json(200, { secret: "JBSWY3DPEHPK3PXP", uri: "otpauth://totp/x", qr: { size: 21, rows: [] }, expires_at: "2026-11-19T10:10:00Z" }),
      "PUT /api/internal/session/mfa/totp": () => problem(409, "no_pending_setup"),
    });
    fireEvent.click(await screen.findByRole("button", { name: "Set up an authenticator app" }));
    fireEvent.change(await screen.findByLabelText("Code from the app"), { target: { value: "123456" } });
    fireEvent.click(screen.getByRole("button", { name: "Confirm" }));
    expect((await screen.findByRole("alert")).textContent).toBe("The set-up expired. Please start again.");
    expect(screen.getByRole("button", { name: "Set up an authenticator app" })).toBeDefined();
  });
});

describe("security settings", () => {
  const status = {
    totp: { created_at: "2026-11-01T09:00:00Z" },
    security_keys: [{ id: "0190a5e4-7b1c-7d2e-8f3a-000000000001", name: "YubiKey", created_at: "2026-11-02T09:00:00Z" }],
    recovery_codes_remaining: 7,
  };

  it("lists the factors and creates new recovery codes after a re-authentication", async () => {
    let confirmed = false;
    const fetchMock = renderAt("/account", {
      "GET /api/internal/session": () => json(200, full),
      "GET /api/internal/session/mfa": () => json(200, status),
      "POST /api/internal/session/reauthenticate": () => {
        confirmed = true;
        return json(204, null);
      },
      "POST /api/internal/session/mfa/recovery-codes": () =>
        confirmed ? json(200, { recovery_codes: ["NEWC-ODES-ARE-HERE"] }) : problem(403, "reauthentication_required"),
    });
    const section = await screen.findByRole("region", { name: "Two-step verification" });
    expect(await within(section).findByText("7 unused recovery codes.")).toBeDefined();
    expect(within(section).getByText("YubiKey")).toBeDefined();

    fireEvent.click(within(section).getByRole("button", { name: "Create new recovery codes" }));
    const dialog = await screen.findByRole("dialog", { name: "Confirm it is you" });
    fireEvent.change(within(dialog).getByLabelText("Your password"), { target: { value: "violet otter balances 42 teacups" } });
    fireEvent.change(within(dialog).getByLabelText("Authentication code"), { target: { value: "123456" } });
    fireEvent.click(within(dialog).getByRole("button", { name: "Confirm" }));
    const codes = await screen.findByRole("region", { name: "Recovery codes" });
    expect(within(codes).getByText("NEWC-ODES-ARE-HERE")).toBeDefined();
    expect(screen.queryByRole("dialog")).toBeNull();
    expect(await bodiesOf(fetchMock, "POST /api/internal/session/reauthenticate")).toEqual([
      { password: "violet otter balances 42 teacups", mfa: { method: "totp", code: "123456" } },
    ]);
  });

  it("refuses to remove the last factor", async () => {
    renderAt("/account", {
      "GET /api/internal/session": () => json(200, full),
      "GET /api/internal/session/mfa": () => json(200, { ...status, totp: undefined }),
      [`DELETE /api/internal/session/mfa/webauthn/credentials/${status.security_keys[0]?.id ?? ""}`]: () => problem(409, "last_factor"),
    });
    fireEvent.click(await screen.findByRole("button", { name: "Remove YubiKey" }));
    expect((await screen.findByRole("alert")).textContent).toBe("Your last second factor cannot be removed. Add another one first.");
  });
});
