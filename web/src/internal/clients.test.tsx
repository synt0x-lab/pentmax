import { QueryClient, QueryClientProvider } from "@tanstack/react-query";
import { createMemoryHistory, RouterProvider } from "@tanstack/react-router";
import { fireEvent, render, screen, within } from "@testing-library/react";
import { describe, expect, it } from "vitest";
import { bodiesOf, json, problem, stubApi, type Handler } from "../shared/test-api";
import { createAppRouter } from "./router";

const adaID = "0190a5e4-7b1c-7d2e-8f3a-123456789abc";
const acmeID = "0190a5e4-7b1c-7d2e-8f3a-1234567890c1";
const lajosID = "0190a5e4-7b1c-7d2e-8f3a-1234567890d1";
const carolID = "0190a5e4-7b1c-7d2e-8f3a-1234567890d2";
const t = "2026-11-17T09:00:00Z";
const lajos = {
  id: lajosID, client_id: acmeID, name: "Kovács Lajos", title: "CISO", email: "lajos@acme.test", phone: "+36 1",
  notes: "", portal_access: false, version: 2, created_at: t, updated_at: t,
};
const carol = { ...lajos, id: carolID, name: "Carol", title: "", email: "carol@acme.test", phone: "", portal_access: true, version: 1 };
const acme = { id: acmeID, name: "ACME Ltd", notes: "Main client", version: 3, created_at: t, updated_at: t, contacts: [lajos] };
const summary = { id: acmeID, name: "ACME Ltd", contact_count: 1, version: 3, created_at: t, updated_at: t };

function renderClients(handlers: Record<string, Handler>, role = "admin") {
  const fetchMock = stubApi({
    "GET /api/internal/session": () =>
      json(200, { user: { id: adaID, email: "ada@example.test", display_name: "Ada", role }, state: "full", password_change_required: false }),
    "GET /api/internal/clients": () => json(200, { clients: [summary] }),
    [`GET /api/internal/clients/${acmeID}`]: () => json(200, acme),
    ...handlers,
  });
  const router = createAppRouter(createMemoryHistory({ initialEntries: ["/clients"] }));
  render(
    <QueryClientProvider client={new QueryClient({ defaultOptions: { queries: { retry: false } } })}>
      <RouterProvider router={router} />
    </QueryClientProvider>,
  );
  return fetchMock;
}

async function openAcme() {
  fireEvent.click(await screen.findByRole("button", { name: "Open ACME Ltd" }));
  return screen.findByRole("region", { name: "ACME Ltd" });
}

function ifMatchOf(fetchMock: ReturnType<typeof stubApi>, key: string): (string | null)[] {
  return fetchMock.mock.calls
    .map((c) => c[0])
    .filter((r) => `${r.method} ${new URL(r.url).pathname}` === key)
    .map((r) => r.headers.get("If-Match"));
}

describe("clients page", () => {
  it("is read-only for pentesters", async () => {
    const withoutNotes: Partial<typeof acme> = { ...acme };
    delete withoutNotes.notes;
    const fetchMock = renderClients(
      { [`GET /api/internal/clients/${acmeID}`]: () => json(200, withoutNotes) },
      "pentester",
    );
    expect(await screen.findByRole("link", { name: "Clients" })).toBeDefined();
    const detail = await openAcme();
    expect(within(detail).getByText("Kovács Lajos")).toBeDefined();
    expect(screen.queryByRole("button", { name: "New client" })).toBeNull();
    expect(within(detail).queryByRole("button", { name: "Save client" })).toBeNull();
    expect(within(detail).queryByLabelText("Notes")).toBeNull();
    expect(within(detail).queryByRole("button", { name: "Add contact" })).toBeNull();
    expect(within(detail).queryByRole("button", { name: "Edit Kovács Lajos" })).toBeNull();
    expect(within(detail).queryByRole("button", { name: "Delete client" })).toBeNull();
    expect(fetchMock.mock.calls.every((c) => c[0].method === "GET")).toBe(true);
  });

  it("explains that a client with engagements stays", async () => {
    renderClients({ [`DELETE /api/internal/clients/${acmeID}`]: () => problem(409, "client_in_use") });
    const detail = await openAcme();
    fireEvent.click(within(detail).getByRole("button", { name: "Delete client" }));
    fireEvent.click(within(detail).getByRole("button", { name: "Yes, delete" }));
    expect((await screen.findByRole("alert")).textContent).toBe(
      "This client has engagements. Delete its engagements first.",
    );
  });

  it("creates a client", async () => {
    const fetchMock = renderClients({
      "POST /api/internal/clients": () => json(201, { ...acme, name: "Beta Kft.", contacts: [] }),
    });
    fireEvent.click(await screen.findByRole("button", { name: "New client" }));
    const form = screen.getByRole("region", { name: "New client" });
    fireEvent.change(within(form).getByLabelText("Name"), { target: { value: "Beta Kft." } });
    fireEvent.change(within(form).getByLabelText("Notes"), { target: { value: "a\nb" } });
    fireEvent.click(within(form).getByRole("button", { name: "Create client" }));
    expect((await screen.findByRole("status")).textContent).toBe("Beta Kft. was created.");
    expect(await bodiesOf(fetchMock, "POST /api/internal/clients")).toEqual([{ name: "Beta Kft.", notes: "a\nb" }]);
  });

  it("saves with the version it was based on", async () => {
    const fetchMock = renderClients({
      [`PUT /api/internal/clients/${acmeID}`]: () => json(200, { ...acme, name: "ACME Group", version: 4 }),
    });
    const detail = await openAcme();
    const save = within(detail).getByRole("button", { name: "Save client" });
    expect((save as HTMLButtonElement).disabled).toBe(true); // nothing changed yet
    fireEvent.change(within(detail).getByLabelText("Name"), { target: { value: "ACME Group" } });
    fireEvent.click(save);
    expect((await screen.findByRole("status")).textContent).toBe("The client was saved.");
    expect(ifMatchOf(fetchMock, `PUT /api/internal/clients/${acmeID}`)).toEqual(['"3"']);
    expect(await bodiesOf(fetchMock, `PUT /api/internal/clients/${acmeID}`)).toEqual([{ name: "ACME Group", notes: "Main client" }]);
  });

  it("reloads instead of overwriting a concurrent change", async () => {
    let current = acme;
    const fetchMock = renderClients({
      [`GET /api/internal/clients/${acmeID}`]: () => json(200, current),
      [`PUT /api/internal/clients/${acmeID}`]: () => {
        current = { ...acme, notes: "Changed by Bob", version: 4 };
        return problem(412, "version_mismatch");
      },
    });
    const detail = await openAcme();
    fireEvent.change(within(detail).getByLabelText("Notes"), { target: { value: "Mine" } });
    fireEvent.click(within(detail).getByRole("button", { name: "Save client" }));
    expect((await screen.findByRole("alert")).textContent).toContain("Someone else changed this in the meantime");
    expect(await within(detail).findByDisplayValue("Changed by Bob")).toBeDefined();
    expect(ifMatchOf(fetchMock, `PUT /api/internal/clients/${acmeID}`)).toEqual(['"3"']);
  });

  it("adds a contact and explains a taken address", async () => {
    const fetchMock = renderClients({
      [`POST /api/internal/clients/${acmeID}/contacts`]: () => problem(409, "email_taken", { field: "email" }),
    });
    const detail = await openAcme();
    fireEvent.click(within(detail).getByRole("button", { name: "Add contact" }));
    const form = within(detail).getByRole("form", { name: "New contact" });
    fireEvent.change(within(form).getByLabelText("Name"), { target: { value: "Kovács Lajos" } });
    fireEvent.change(within(form).getByLabelText(/^E-mail address/), { target: { value: "lajos@acme.test" } });
    fireEvent.click(within(form).getByRole("button", { name: "Add contact" }));
    expect((await screen.findByRole("alert")).textContent).toBe("This e-mail address already belongs to another contact.");
    expect(await bodiesOf(fetchMock, `POST /api/internal/clients/${acmeID}/contacts`)).toEqual([
      { name: "Kovács Lajos", title: "", email: "lajos@acme.test", phone: "", notes: "" },
    ]);
  });

  it("names the invalid field", async () => {
    renderClients({
      [`PUT /api/internal/clients/${acmeID}/contacts/${lajosID}`]: () => problem(400, "invalid_field", { field: "phone" }),
    });
    const detail = await openAcme();
    fireEvent.click(within(detail).getByRole("button", { name: "Edit Kovács Lajos" }));
    const form = within(detail).getByRole("form", { name: "Edit Kovács Lajos" });
    fireEvent.change(within(form).getByLabelText("Phone"), { target: { value: "<x>" } });
    fireEvent.click(within(form).getByRole("button", { name: "Save contact" }));
    expect((await screen.findByRole("alert")).textContent).toBe("The phone number is missing or not valid.");
  });

  it("deletes a contact after confirmation", async () => {
    const fetchMock = renderClients({
      [`DELETE /api/internal/clients/${acmeID}/contacts/${lajosID}`]: () => json(204, null),
    });
    const detail = await openAcme();
    fireEvent.click(within(detail).getByRole("button", { name: "Delete" }));
    const confirm = within(detail).getByRole("group", { name: "Delete Kovács Lajos?" });
    fireEvent.click(within(confirm).getByRole("button", { name: "Yes, delete" }));
    expect((await screen.findByRole("status")).textContent).toBe("Kovács Lajos was deleted.");
    expect(ifMatchOf(fetchMock, `DELETE /api/internal/clients/${acmeID}/contacts/${lajosID}`)).toEqual(['"2"']);
  });

  it("protects contacts with portal access", async () => {
    renderClients({
      [`GET /api/internal/clients/${acmeID}`]: () => json(200, { ...acme, contacts: [carol] }),
    });
    const detail = await openAcme();
    expect(within(detail).getByText("Portal access")).toBeDefined();
    expect(within(detail).queryByRole("button", { name: "Delete" })).toBeNull();
    expect(within(detail).queryByRole("button", { name: "Delete client" })).toBeNull();
    fireEvent.click(within(detail).getByRole("button", { name: "Edit Carol" }));
    const form = within(detail).getByRole("form", { name: "Edit Carol" });
    expect(within(form).getByLabelText<HTMLInputElement>(/^E-mail address/).disabled).toBe(true);
  });

  it("deletes a client after confirmation", async () => {
    let clients = [summary];
    const fetchMock = renderClients({
      "GET /api/internal/clients": () => json(200, { clients }),
      [`DELETE /api/internal/clients/${acmeID}`]: () => {
        clients = [];
        return json(204, null);
      },
    });
    const detail = await openAcme();
    fireEvent.click(within(detail).getByRole("button", { name: "Delete client" }));
    fireEvent.click(within(detail).getByRole("button", { name: "Yes, delete" }));
    expect((await screen.findByRole("status")).textContent).toBe("ACME Ltd was deleted.");
    expect(await screen.findByText("There are no clients yet.")).toBeDefined();
    expect(screen.queryByRole("region", { name: "ACME Ltd" })).toBeNull();
    expect(ifMatchOf(fetchMock, `DELETE /api/internal/clients/${acmeID}`)).toEqual(['"3"']);
  });
});

describe("portal access", () => {
  const token = "B".repeat(43);

  it("invites a contact and shows the link once", async () => {
    let invited: string | undefined;
    const fetchMock = renderClients({
      [`GET /api/internal/clients/${acmeID}`]: () =>
        json(200, { ...acme, contacts: [{ ...lajos, ...(invited === undefined ? {} : { portal_invitation_expires_at: invited }) }] }),
      [`POST /api/internal/clients/${acmeID}/contacts/${lajosID}/invitation`]: () => {
        invited = "2026-11-20T09:00:00Z";
        return json(201, { token, expires_at: invited, portal_url: "https://portal.example.test" });
      },
    });
    const detail = await openAcme();
    fireEvent.click(within(detail).getByRole("button", { name: "Invite Kovács Lajos" }));
    const box = await screen.findByRole("region", { name: "Invitation link" });
    expect(within(box).getByLabelText<HTMLInputElement>("Invitation link").value).toBe(
      `https://portal.example.test/portal/invite#${token}`,
    );
    expect(await within(detail).findByText(/^Invited until/)).toBeDefined();
    expect(within(detail).getByRole("button", { name: "New invitation link for Kovács Lajos" })).toBeDefined();
    fireEvent.click(within(box).getByRole("button", { name: "Done" }));
    expect(screen.queryByRole("region", { name: "Invitation link" })).toBeNull();
    // The token is never part of a request URL.
    expect(fetchMock.mock.calls.some((c) => c[0].url.includes(token))).toBe(false);
    // Without outbound mail there is no e-mail option.
    expect(within(detail).queryByRole("button", { name: /^E-mail/ })).toBeNull();
  });

  it("e-mails an invitation without showing the link", async () => {
    const fetchMock = renderClients({
      "GET /api/internal/password-reset": () => json(200, { available: true }),
      [`POST /api/internal/clients/${acmeID}/contacts/${lajosID}/invitation`]: () =>
        json(201, { emailed: true, expires_at: "2026-11-20T09:00:00Z" }),
    });
    const detail = await openAcme();
    fireEvent.click(await within(detail).findByRole("button", { name: "E-mail an invitation to Kovács Lajos" }));
    expect(await screen.findByText("An invitation e-mail is on its way to lajos@acme.test.")).toBeDefined();
    expect(screen.queryByRole("region", { name: "Invitation link" })).toBeNull();
    expect(await bodiesOf(fetchMock, `POST /api/internal/clients/${acmeID}/contacts/${lajosID}/invitation`)).toEqual([
      { send_email: true },
    ]);
  });

  it("builds the link on this origin without a portal URL", async () => {
    const { invitationURL } = await import("./clients");
    expect(invitationURL(token, undefined)).toBe(`${window.location.origin}/portal/invite#${token}`);
  });

  it("explains a refused invitation", async () => {
    renderClients({
      [`POST /api/internal/clients/${acmeID}/contacts/${lajosID}/invitation`]: () => problem(409, "email_taken"),
    });
    const detail = await openAcme();
    fireEvent.click(within(detail).getByRole("button", { name: "Invite Kovács Lajos" }));
    expect((await screen.findByRole("alert")).textContent).toBe(
      "An account with the contact's e-mail address exists already. Portal accounts need their own address.",
    );
  });

  it("cancels a pending invitation", async () => {
    const fetchMock = renderClients({
      [`GET /api/internal/clients/${acmeID}`]: () =>
        json(200, { ...acme, contacts: [{ ...lajos, portal_invitation_expires_at: "2026-11-20T09:00:00Z" }] }),
      [`DELETE /api/internal/clients/${acmeID}/contacts/${lajosID}/invitation`]: () => json(204, null),
    });
    const detail = await openAcme();
    fireEvent.click(within(detail).getByRole("button", { name: "Cancel the invitation of Kovács Lajos" }));
    expect((await screen.findByRole("status")).textContent).toBe(
      "The invitation for Kovács Lajos was cancelled; the link no longer works.",
    );
    expect(fetchMock.mock.calls.filter((c) => c[0].method === "DELETE")).toHaveLength(1);
  });

  it("revokes portal access after confirmation", async () => {
    const fetchMock = renderClients({
      [`GET /api/internal/clients/${acmeID}`]: () => json(200, { ...acme, contacts: [carol] }),
      [`POST /api/internal/clients/${acmeID}/contacts/${carolID}/portal-access/revoke`]: () => json(204, null),
    });
    const detail = await openAcme();
    expect(within(detail).queryByRole("button", { name: /Invite/ })).toBeNull();
    fireEvent.click(within(detail).getByRole("button", { name: "Revoke portal access" }));
    fireEvent.click(within(detail).getByRole("button", { name: "Yes, revoke" }));
    expect((await screen.findByRole("status")).textContent).toBe(
      "The portal access of Carol was revoked. The portal account was removed and its sessions ended.",
    );
    expect(fetchMock.mock.calls.filter((c) => c[0].method === "POST")).toHaveLength(1);
  });

  it("offers no invitation without an e-mail address", async () => {
    renderClients({
      [`GET /api/internal/clients/${acmeID}`]: () => json(200, { ...acme, contacts: [{ ...lajos, email: undefined }] }),
    });
    const detail = await openAcme();
    expect(within(detail).getByText("Kovács Lajos")).toBeDefined();
    expect(within(detail).queryByRole("button", { name: /Invite/ })).toBeNull();
  });
});