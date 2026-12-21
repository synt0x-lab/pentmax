import { QueryClient, QueryClientProvider } from "@tanstack/react-query";
import { act, fireEvent, render, screen, within } from "@testing-library/react";
import { afterEach, describe, expect, it, vi } from "vitest";
import { bodiesOf, json, problem, stubApi, type Handler } from "../shared/test-api";
import type { VaultEntry } from "./api/client";
import { revealSeconds, VaultSection } from "./vault";

const gID = "0190a5e4-7b1c-7d2e-8f3a-1234567890e1";
const vID = "0190a5e4-7b1c-7d2e-8f3a-1234567890f1";
const base = `/api/internal/engagements/${gID}/vault`;
const t = "2026-11-20T09:00:00Z";
const secret = "hunter2-canary";

const entry: VaultEntry = {
  id: vID,
  label: "App admin",
  kind: "password",
  username: "admin",
  target: "https://app.example.test/",
  notes: "",
  secret_set_at: t,
  created_via: "portal",
  created_by: { id: "0190a5e4-7b1c-7d2e-8f3a-1234567890c2", display_name: "Carol" },
  created_at: t,
  updated_by: { id: "0190a5e4-7b1c-7d2e-8f3a-1234567890c2", display_name: "Carol" },
  updated_at: t,
  version: 3,
};

function renderVault(handlers: Record<string, Handler>, state = "testing") {
  const fetchMock = stubApi({ [`GET ${base}`]: () => json(200, { entries: [entry] }), ...handlers });
  render(
    <QueryClientProvider client={new QueryClient({ defaultOptions: { queries: { retry: false } } })}>
      <VaultSection engagementId={gID} engagementState={state} />
    </QueryClientProvider>,
  );
  return fetchMock;
}

afterEach(() => {
  vi.useRealTimers();
});

describe("vault section", () => {
  it("lists descriptions and never a secret", async () => {
    renderVault({});
    expect(await screen.findByText("App admin")).toBeDefined();
    expect(screen.getByText(/given by the client \(Carol/)).toBeDefined();
    expect(screen.getByText(/Stored until the engagement ends/)).toBeDefined();
    expect(document.body.textContent).not.toContain(secret);
  });

  it("reveals after re-authentication, masked, and drops the secret after 30 seconds", async () => {
    vi.useFakeTimers({ shouldAdvanceTime: true });
    let calls = 0;
    const fetchMock = renderVault({
      [`POST ${base}/${vID}/reveal`]: () => {
        calls++;
        return calls === 1 ? problem(403, "reauthentication_required") : json(200, { secret });
      },
      "POST /api/internal/session/reauthenticate": () => json(204, null),
    });
    fireEvent.click(await screen.findByRole("button", { name: "Reveal App admin" }));
    const dialog = await screen.findByRole("dialog");
    fireEvent.change(within(dialog).getByLabelText("Your password"), { target: { value: "correct horse battery" } });
    fireEvent.change(within(dialog).getByLabelText("Authentication code"), { target: { value: "123456" } });
    fireEvent.click(within(dialog).getByRole("button", { name: "Confirm" }));

    const region = await screen.findByRole("region", { name: "Revealed secret" });
    expect(region.textContent).not.toContain(secret);
    fireEvent.click(within(region).getByRole("button", { name: "Show" }));
    expect(region.textContent).toContain(secret);
    expect(calls).toBe(2);
    expect(await bodiesOf(fetchMock, "POST /api/internal/session/reauthenticate")).toHaveLength(1);

    act(() => {
      vi.advanceTimersByTime(revealSeconds * 1000);
    });
    expect(screen.queryByRole("region", { name: "Revealed secret" })).toBeNull();
    expect(document.body.textContent).not.toContain(secret);
  });

  it("explains a shredded secret", async () => {
    renderVault({ [`POST ${base}/${vID}/reveal`]: () => problem(409, "vault_shredded") });
    fireEvent.click(await screen.findByRole("button", { name: "Reveal App admin" }));
    expect((await screen.findByRole("alert")).textContent).toContain("The secret was deleted");
  });

  it("changes an entry with its version and keeps the secret unless a new one is typed", async () => {
    const fetchMock = renderVault({ [`PUT ${base}/${vID}`]: () => json(200, { ...entry, label: "App root", version: 4 }) });
    fireEvent.click(await screen.findByRole("button", { name: "Change App admin" }));
    const form = screen.getByRole("form", { name: "Change App admin" });
    fireEvent.change(within(form).getByLabelText("Name"), { target: { value: "App root" } });
    fireEvent.click(within(form).getByRole("button", { name: "Save changes" }));
    expect((await screen.findByRole("status")).textContent).toBe("The credential was changed.");
    expect(await bodiesOf(fetchMock, `PUT ${base}/${vID}`)).toEqual([
      { label: "App root", kind: "password", username: "admin", target: "https://app.example.test/", notes: "" },
    ]);
    const req = fetchMock.mock.calls.map((c) => c[0]).find((r) => r.method === "PUT");
    expect(req?.headers.get("If-Match")).toBe('"3"');
  });

  it("reports an invalid field without repeating the input", async () => {
    renderVault({
      [`POST ${base}`]: () => problem(400, "invalid_field", { field: "expires_at", reason: "too_late" }),
    });
    fireEvent.click(await screen.findByRole("button", { name: "Add credential" }));
    const form = screen.getByRole("form", { name: "New credential" });
    fireEvent.change(within(form).getByLabelText("Name"), { target: { value: "VPN" } });
    fireEvent.change(within(form).getByLabelText("Secret"), { target: { value: secret } });
    fireEvent.click(within(form).getByRole("button", { name: "Store credential" }));
    expect((await screen.findByRole("alert")).textContent).toBe("Delete after must be at most 180 days from now.");
    expect(document.body.textContent).not.toContain(secret);
  });

  it("offers no changes once the engagement left testing", async () => {
    renderVault({}, "reporting");
    expect(await screen.findByRole("button", { name: "Reveal App admin" })).toBeDefined();
    expect(screen.queryByRole("button", { name: "Add credential" })).toBeNull();
    expect(screen.queryByRole("button", { name: "Change App admin" })).toBeNull();
  });
});
