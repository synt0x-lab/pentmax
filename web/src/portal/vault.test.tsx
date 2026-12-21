import { QueryClient, QueryClientProvider } from "@tanstack/react-query";
import { fireEvent, render, screen, within } from "@testing-library/react";
import { describe, expect, it } from "vitest";
import { bodiesOf, json, problem, stubApi, type Handler } from "../shared/test-api";
import type { PortalVaultEntry } from "./api/client";
import { PortalVault } from "./vault";

const gID = "0190a5e4-7b1c-7d2e-8f3a-1234567890e1";
const base = `/api/portal/engagements/${gID}/vault`;
const t = "2026-11-20T09:00:00Z";

const own: PortalVaultEntry = {
  id: "0190a5e4-7b1c-7d2e-8f3a-1234567890f1",
  label: "VPN",
  kind: "password",
  username: "tester",
  target: "vpn.example.test",
  notes: "",
  secret_set_at: t,
  created_via: "portal",
  created_at: t,
  updated_at: t,
  version: 1,
  editable: true,
};
const team: PortalVaultEntry = {
  ...own,
  id: "0190a5e4-7b1c-7d2e-8f3a-1234567890f2",
  label: "Team key",
  kind: "ssh_key",
  created_via: "internal",
  editable: false,
  shredded_at: t,
  shred_reason: "expired",
};

function renderPortalVault(handlers: Record<string, Handler>, state = "scoping") {
  const fetchMock = stubApi({ [`GET ${base}`]: () => json(200, { entries: [own, team] }), ...handlers });
  render(
    <QueryClientProvider client={new QueryClient({ defaultOptions: { queries: { retry: false } } })}>
      <PortalVault engagementId={gID} engagementState={state} />
    </QueryClientProvider>,
  );
  return fetchMock;
}

describe("portal vault", () => {
  it("lists the descriptions; only the client's own entries can be changed", async () => {
    renderPortalVault({});
    expect(await screen.findByText("VPN")).toBeDefined();
    expect(screen.getByRole("button", { name: "Change VPN" })).toBeDefined();
    expect(screen.queryByRole("button", { name: "Change Team key" })).toBeNull();
    expect(screen.getByText(/Secret deleted at its expiry/)).toBeDefined();
    expect(screen.queryByRole("button", { name: /Reveal/ })).toBeNull();
  });

  it("gives a credential and clears the secret field", async () => {
    const fetchMock = renderPortalVault({ [`POST ${base}`]: () => json(201, own) });
    fireEvent.click(await screen.findByRole("button", { name: "Give a credential" }));
    const form = screen.getByRole("form", { name: "New credential" });
    fireEvent.change(within(form).getByLabelText("Name"), { target: { value: "VPN" } });
    fireEvent.change(within(form).getByLabelText("Secret"), { target: { value: "s3cret" } });
    fireEvent.click(within(form).getByRole("button", { name: "Store credential" }));
    expect((await screen.findByRole("status")).textContent).toBe("The credential was stored for the testing team.");
    expect(await bodiesOf(fetchMock, `POST ${base}`)).toEqual([
      { label: "VPN", kind: "password", username: "", target: "", notes: "", secret: "s3cret" },
    ]);
    expect(screen.queryByRole("form", { name: "New credential" })).toBeNull();
  });

  it("deletes after a confirmation, with the version", async () => {
    const fetchMock = renderPortalVault({ [`DELETE ${base}/${own.id}`]: () => json(204, null) });
    fireEvent.click(await screen.findByRole("button", { name: "Delete VPN" }));
    fireEvent.click(screen.getByRole("button", { name: "Confirm deletion" }));
    expect((await screen.findByRole("status")).textContent).toBe("The credential was deleted.");
    const req = fetchMock.mock.calls.map((c) => c[0]).find((r) => r.method === "DELETE");
    expect(req?.headers.get("If-Match")).toBe('"1"');
  });

  it("explains the limit", async () => {
    renderPortalVault({ [`POST ${base}`]: () => problem(409, "too_many_vault_entries") });
    fireEvent.click(await screen.findByRole("button", { name: "Give a credential" }));
    const form = screen.getByRole("form", { name: "New credential" });
    fireEvent.change(within(form).getByLabelText("Name"), { target: { value: "VPN" } });
    fireEvent.change(within(form).getByLabelText("Secret"), { target: { value: "s3cret" } });
    fireEvent.click(within(form).getByRole("button", { name: "Store credential" }));
    expect((await screen.findByRole("alert")).textContent).toContain("maximum number of credentials");
  });

  it("explains the rate limit", async () => {
    renderPortalVault({ [`POST ${base}`]: () => problem(429, "rate_limited") });
    fireEvent.click(await screen.findByRole("button", { name: "Give a credential" }));
    const form = screen.getByRole("form", { name: "New credential" });
    fireEvent.change(within(form).getByLabelText("Name"), { target: { value: "VPN" } });
    fireEvent.change(within(form).getByLabelText("Secret"), { target: { value: "s3cret" } });
    fireEvent.click(within(form).getByRole("button", { name: "Store credential" }));
    expect((await screen.findByRole("alert")).textContent).toBe("Too many changes in a short time. Wait a moment and try again.");
  });

  it("takes no new credentials after testing", async () => {
    renderPortalVault({}, "delivered");
    expect(await screen.findByText("VPN")).toBeDefined();
    expect(screen.queryByRole("button", { name: "Give a credential" })).toBeNull();
  });
});
