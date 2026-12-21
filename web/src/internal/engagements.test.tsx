import { QueryClient, QueryClientProvider } from "@tanstack/react-query";
import { createMemoryHistory, RouterProvider } from "@tanstack/react-router";
import { fireEvent, render, screen, within } from "@testing-library/react";
import { describe, expect, it } from "vitest";
import { bodiesOf, json, problem, stubApi, type Handler } from "../shared/test-api";
import { createAppRouter } from "./router";

const adaID = "0190a5e4-7b1c-7d2e-8f3a-123456789abc";
const peteID = "0190a5e4-7b1c-7d2e-8f3a-1234567890b1";
const paulID = "0190a5e4-7b1c-7d2e-8f3a-1234567890b2";
const acmeID = "0190a5e4-7b1c-7d2e-8f3a-1234567890c1";
const webID = "0190a5e4-7b1c-7d2e-8f3a-1234567890e1";
const t = "2026-11-17T09:00:00Z";

const user = (id: string, name: string, role: string, active = true) => ({
  id,
  email: `${name.toLowerCase()}@example.test`,
  display_name: name,
  role,
  active,
  has_password: true,
  password_change_required: false,
  failed_logins: 0,
  created_at: t,
});
const member = (id: string, name: string, role: string) => ({
  user_id: id,
  display_name: name,
  email: `${name.toLowerCase()}@example.test`,
  role,
  active: true,
  assigned_at: t,
});
const summary = {
  id: webID,
  name: "Web app test",
  client: { id: acmeID, name: "ACME Ltd" },
  owner: { id: peteID, display_name: "Pete" },
  report_locale: "en",
  state: "draft",
  version: 2,
  created_at: t,
  updated_at: t,
};
const web = {
  ...summary,
  description: "Scope: app",
  team: [member(peteID, "Pete", "pentester")],
  transitions: ["scoping", "cancelled"],
};

function renderEngagements(handlers: Record<string, Handler>, role = "admin") {
  const fetchMock = stubApi({
    "GET /api/internal/session": () =>
      json(200, {
        user: { id: adaID, email: "ada@example.test", display_name: "Ada", role },
        state: "full",
        password_change_required: false,
      }),
    "GET /api/internal/engagements": () => json(200, { engagements: [summary] }),
    [`GET /api/internal/engagements/${webID}`]: () => json(200, web),
    [`GET /api/internal/engagements/${webID}/scope`]: () => json(200, { items: [], warnings: [] }),
    [`GET /api/internal/engagements/${webID}/questionnaires`]: () => json(200, { questionnaires: [] }),
    [`GET /api/internal/engagements/${webID}/vault`]: () => json(200, { entries: [] }),
    [`GET /api/internal/engagements/${webID}/retests`]: () => json(200, { items: [], published_findings: [] }),
    [`GET /api/internal/engagements/${webID}/files`]: () => json(200, { items: [], max_bytes: 104857600 }),
    [`GET /api/internal/engagements/${webID}/authorizations`]: () => json(200, { items: [], document_max_bytes: 104857600 }),
    [`GET /api/internal/engagements/${webID}/testing-windows`]: () => json(200, { items: [] }),
    [`GET /api/internal/engagements/${webID}/emergency-contacts`]: () => json(200, { items: [] }),
    [`GET /api/internal/engagements/${webID}/timeline`]: () => json(200, { items: [] }),
    [`GET /api/internal/engagements/${webID}/findings`]: () => json(200, { items: [] }),
    [`GET /api/internal/engagements/${webID}/imports`]: () => json(200, { items: [], max_bytes: 67108864 }),
    [`GET /api/internal/engagements/${webID}/checklists`]: () => json(200, { items: [] }),
    [`GET /api/internal/engagements/${webID}/report-summary`]: () =>
      json(200, { summary: "", doc: { type: "document", children: [] }, version: 0 }),
    [`GET /api/internal/engagements/${webID}/reports`]: () => json(200, { items: [], renderer_available: false, review_required: false }),
    "GET /api/internal/clients": () =>
      json(200, { clients: [{ id: acmeID, name: "ACME Ltd", contact_count: 0, version: 1, created_at: t, updated_at: t }] }),
    "GET /api/internal/users": () =>
      json(200, {
        users: [
          user(adaID, "Ada", "admin"),
          user(peteID, "Pete", "pentester"),
          user(paulID, "Paul", "pentester"),
          user("0190a5e4-7b1c-7d2e-8f3a-1234567890f1", "Carol", "client"),
          user("0190a5e4-7b1c-7d2e-8f3a-1234567890f2", "Gone", "pentester", false),
        ],
      }),
    ...handlers,
  });
  const router = createAppRouter(createMemoryHistory({ initialEntries: ["/engagements"] }));
  render(
    <QueryClientProvider client={new QueryClient({ defaultOptions: { queries: { retry: false } } })}>
      <RouterProvider router={router} />
    </QueryClientProvider>,
  );
  return fetchMock;
}

async function openWeb() {
  fireEvent.click(await screen.findByRole("button", { name: "Open Web app test" }));
  return screen.findByRole("region", { name: "Web app test" });
}

function ifMatchOf(fetchMock: ReturnType<typeof stubApi>, key: string): (string | null)[] {
  return fetchMock.mock.calls
    .map((c) => c[0])
    .filter((r) => `${r.method} ${new URL(r.url).pathname}` === key)
    .map((r) => r.headers.get("If-Match"));
}

describe("engagements page", () => {
  it("shows pentesters their engagements read-only", async () => {
    const fetchMock = renderEngagements({}, "pentester");
    const detail = await openWeb();
    expect(within(detail).getByText("Scope: app")).toBeDefined();
    expect(within(detail).getByText("Owner")).toBeDefined();
    expect(screen.queryByRole("button", { name: "New engagement" })).toBeNull();
    expect(within(detail).queryByRole("button", { name: "Save engagement" })).toBeNull();
    expect(within(detail).queryByRole("button", { name: "Delete engagement" })).toBeNull();
    expect(within(detail).queryByRole("form", { name: "Add team member" })).toBeNull();
    // Pentesters cannot list users; the page does not try.
    expect(fetchMock.mock.calls.some((c) => c[0].url.includes("/users"))).toBe(false);
  });

  it("tells pentesters without engagements", async () => {
    renderEngagements({ "GET /api/internal/engagements": () => json(200, { engagements: [] }) }, "pentester");
    expect(await screen.findByText("You are not assigned to any engagement yet.")).toBeDefined();
  });

  it("creates an engagement for a client with an owner", async () => {
    const fetchMock = renderEngagements({
      "POST /api/internal/engagements": () => json(201, web),
    });
    fireEvent.click(await screen.findByRole("button", { name: "New engagement" }));
    const form = await screen.findByRole("form", { name: "New engagement" });
    fireEvent.change(within(form).getByLabelText("Client"), { target: { value: acmeID } });
    fireEvent.change(within(form).getByLabelText("Name"), { target: { value: "Web app test" } });
    const owner = within(form).getByLabelText("Owner");
    // Portal accounts and deactivated users are not offered.
    expect(within(owner).queryByText(/Carol/)).toBeNull();
    expect(within(owner).queryByText(/Gone/)).toBeNull();
    fireEvent.change(owner, { target: { value: peteID } });
    fireEvent.click(within(form).getByRole("button", { name: "Create engagement" }));
    expect((await screen.findByRole("status")).textContent).toBe("Web app test was created.");
    expect(await bodiesOf(fetchMock, "POST /api/internal/engagements")).toEqual([
      { name: "Web app test", description: "", report_locale: "en", owner_id: peteID, client_id: acmeID },
    ]);
  });

  it("saves with the version it was based on and explains a conflict", async () => {
    const fetchMock = renderEngagements({
      [`PUT /api/internal/engagements/${webID}`]: () => problem(412, "version_mismatch"),
    });
    const detail = await openWeb();
    const form = await within(detail).findByRole("form", { name: "Edit Web app test" });
    fireEvent.change(within(form).getByLabelText("Owner"), { target: { value: paulID } });
    fireEvent.click(within(form).getByRole("button", { name: "Save engagement" }));
    expect((await screen.findByRole("alert")).textContent).toContain("Someone else changed this engagement");
    expect(ifMatchOf(fetchMock, `PUT /api/internal/engagements/${webID}`)).toEqual(['"2"']);
  });

  it("manages the team without removing the owner", async () => {
    const fetchMock = renderEngagements({
      [`PUT /api/internal/engagements/${webID}/assignments/${paulID}`]: () => json(204, null),
    });
    const detail = await openWeb();
    // The owner has no remove button.
    expect(within(detail).queryByRole("button", { name: "Remove" })).toBeNull();
    const add = await within(detail).findByRole("form", { name: "Add team member" });
    const select = within(add).getByLabelText("Add team member");
    expect(within(select).queryByText(/Pete/)).toBeNull(); // already on the team
    fireEvent.change(select, { target: { value: paulID } });
    fireEvent.click(within(add).getByRole("button", { name: "Add" }));
    expect((await screen.findByRole("status")).textContent).toBe("The team member was added.");
    expect(ifMatchOf(fetchMock, `PUT /api/internal/engagements/${webID}/assignments/${paulID}`)).toEqual([null]);
  });

  it("removes a member after confirmation", async () => {
    renderEngagements({
      [`GET /api/internal/engagements/${webID}`]: () =>
        json(200, { ...web, team: [...web.team, member(paulID, "Paul", "pentester")] }),
      [`DELETE /api/internal/engagements/${webID}/assignments/${paulID}`]: () => json(204, null),
    });
    const detail = await openWeb();
    fireEvent.click(await within(detail).findByRole("button", { name: "Remove" }));
    const confirm = within(detail).getByRole("group", { name: "Remove Paul from the team?" });
    fireEvent.click(within(confirm).getByRole("button", { name: "Yes, remove" }));
    expect((await screen.findByRole("status")).textContent).toBe("Paul was removed from the team.");
  });

  it("deletes an engagement with its version", async () => {
    let list = [summary];
    const fetchMock = renderEngagements({
      "GET /api/internal/engagements": () => json(200, { engagements: list }),
      [`DELETE /api/internal/engagements/${webID}`]: () => {
        list = [];
        return json(204, null);
      },
    });
    const detail = await openWeb();
    fireEvent.click(within(detail).getByRole("button", { name: "Delete engagement" }));
    fireEvent.click(within(detail).getByRole("button", { name: "Yes, delete" }));
    expect((await screen.findByRole("status")).textContent).toBe("Web app test was deleted.");
    expect(await screen.findByText("There are no engagements yet.")).toBeDefined();
    expect(ifMatchOf(fetchMock, `DELETE /api/internal/engagements/${webID}`)).toEqual(['"2"']);
  });

  it("filters the list and sums up the open findings", async () => {
    renderEngagements({
      "GET /api/internal/engagements": () =>
        json(200, {
          engagements: [
            { ...summary, state: "testing", open_findings: { critical: 1, high: 2, medium: 0, low: 0, info: 0 } },
            {
              ...summary,
              id: "0190a5e4-7b1c-7d2e-8f3a-1234567890e2",
              name: "API test",
              client: { id: acmeID, name: "Globex" },
              owner: { id: paulID, display_name: "Paul" },
              state: "closed",
              open_findings: { critical: 0, high: 0, medium: 0, low: 0, info: 0 },
            },
          ],
        }),
    });
    expect(await screen.findByText("2 engagements · 1 active")).toBeDefined();
    expect(screen.getByRole("img", { name: "1 critical, 2 high" })).toBeDefined();
    expect(screen.getByText("None")).toBeDefined();

    fireEvent.click(screen.getByRole("button", { name: "Closed 1" }));
    expect(screen.getByRole("button", { name: "Closed 1" }).getAttribute("aria-pressed")).toBe("true");
    expect(screen.queryByRole("button", { name: "Open Web app test" })).toBeNull();
    expect(screen.getByRole("button", { name: "Open API test" })).toBeDefined();

    fireEvent.click(screen.getByRole("button", { name: "All 2" }));
    fireEvent.change(screen.getByLabelText("Owner"), { target: { value: peteID } });
    expect(screen.getByRole("button", { name: "Open Web app test" })).toBeDefined();
    expect(screen.queryByRole("button", { name: "Open API test" })).toBeNull();

    fireEvent.change(screen.getByLabelText("Owner"), { target: { value: "" } });
    fireEvent.change(screen.getByRole("searchbox", { name: "Filter by name or client" }), { target: { value: "globex" } });
    expect(screen.getByRole("button", { name: "Open API test" })).toBeDefined();
    expect(screen.queryByRole("button", { name: "Open Web app test" })).toBeNull();
    fireEvent.change(screen.getByRole("searchbox", { name: "Filter by name or client" }), { target: { value: "nothing" } });
    expect(screen.getByText("No engagement matches the filters.")).toBeDefined();
  });

  it("offers deletion for drafts only", async () => {
    renderEngagements({
      "GET /api/internal/engagements": () => json(200, { engagements: [{ ...summary, state: "scoping" }] }),
      [`GET /api/internal/engagements/${webID}`]: () =>
        json(200, { ...web, state: "scoping", transitions: ["ready", "cancelled"] }),
    });
    const detail = await openWeb();
    expect(await within(detail).findByRole("button", { name: "Move to Ready" })).toBeDefined();
    expect(within(detail).queryByRole("button", { name: "Delete engagement" })).toBeNull();
    // The open engagement takes the page; its header shows the state.
    expect(screen.queryByRole("table")).toBeNull();
    expect(within(detail).getAllByText("Scoping").length).toBeGreaterThan(0);
  });

  it("shows a tombstone without its contents", async () => {
    const fetchMock = renderEngagements({
      "GET /api/internal/engagements": () =>
        json(200, { engagements: [{ ...summary, state: "purged", client: { name: "ACME Ltd" } }] }),
      [`GET /api/internal/engagements/${webID}`]: () =>
        json(200, {
          ...web,
          state: "purged",
          description: "",
          client: { name: "ACME Ltd" },
          team: [],
          transitions: [],
          purged: {
            at: t,
            mode: "manual",
            by: { id: adaID, display_name: "Ada" },
            report: { deleted: { findings: 2 }, files: 0 },
          },
        }),
    });
    const detail = await openWeb();
    expect(within(detail).getByText(/Purged by Ada/)).toBeDefined();
    expect(within(detail).queryByRole("form", { name: "Edit Web app test" })).toBeNull();
    expect(within(detail).queryByRole("button", { name: "Delete engagement" })).toBeNull();
    // The deleted contents are not even asked for.
    expect(fetchMock.mock.calls.some((c) => c[0].url.endsWith("/scope"))).toBe(false);
  });

  it("shows a retention purge with its report", async () => {
    renderEngagements({
      "GET /api/internal/engagements": () =>
        json(200, { engagements: [{ ...summary, state: "purged", client: { name: "ACME Ltd" } }] }),
      [`GET /api/internal/engagements/${webID}`]: () =>
        json(200, {
          ...web,
          state: "purged",
          description: "",
          client: { name: "ACME Ltd" },
          team: [],
          transitions: [],
          purged: {
            at: t,
            mode: "retention",
            report: { retention_days: 180, deleted: { findings: 3, files: 2 }, files: 2, blobs: { removed: 2, failed: 0 } },
          },
        }),
    });
    const detail = await openWeb();
    expect(within(detail).getByText(/Purged automatically at the end of the retention period/)).toBeDefined();
    expect(within(detail).getByText(/Deleted 3 findings, 2 files\. All 2 stored files removed\./)).toBeDefined();
  });

  it("shows a closed engagement read-only apart from its owner", async () => {
    const closed = { ...web, state: "closed", transitions: [] };
    renderEngagements({
      "GET /api/internal/engagements": () => json(200, { engagements: [{ ...summary, state: "closed" }] }),
      [`GET /api/internal/engagements/${webID}`]: () => json(200, closed),
      [`GET /api/internal/engagements/${webID}/scope`]: () =>
        json(200, {
          items: [{ id: "0190a5e4-7b1c-7d2e-8f3a-1234567890d1", type: "cidr", value: "10.0.0.0/24", ports: "", in_scope: true, notes: "", version: 1, created_at: t, updated_at: t }],
          warnings: [],
        }),
      [`GET /api/internal/engagements/${webID}/files`]: () =>
        json(200, {
          items: [{ id: "0190a5e4-7b1c-7d2e-8f3a-1234567890d2", filename: "notes.txt", content_type: "text/plain", size: 5, sha256: "a".repeat(64), uploaded_by: adaID, uploader_name: "Ada", created_at: t }],
          max_bytes: 104857600,
        }),
      [`GET /api/internal/engagements/${webID}/reports`]: () => json(200, { items: [], renderer_available: true, review_required: false }),
    });
    const detail = await openWeb();
    expect(await within(detail).findByRole("note")).toHaveProperty("textContent", expect.stringContaining("closed: its content is read-only") as string);
    const noButtons = (...names: string[]) => {
      for (const name of names) {
        expect(within(detail).queryByRole("button", { name })).toBeNull();
      }
    };
    fireEvent.click(within(detail).getByRole("tab", { name: /^Scope/ }));
    expect(await within(detail).findByText("10.0.0.0/24")).toBeDefined();
    noButtons("Add scope item", "Import CSV", "Delete 10.0.0.0/24");
    fireEvent.click(within(detail).getByRole("tab", { name: /^Files/ }));
    expect(await within(detail).findByText("notes.txt")).toBeDefined();
    noButtons("Delete notes.txt");
    expect(within(detail).queryByText("Upload file")).toBeNull();
    fireEvent.click(within(detail).getByRole("tab", { name: /^Findings/ }));
    noButtons("Add finding", "Add from library");
    expect(within(detail).queryByText("Import scan results")).toBeNull();
    fireEvent.click(within(detail).getByRole("tab", { name: /^Checklists/ }));
    noButtons("Start a checklist");
    fireEvent.click(within(detail).getByRole("tab", { name: /^Report/ }));
    noButtons("Write summary");
    expect(within(detail).queryByRole("button", { name: /Make report version|Generate/ })).toBeNull();
    // The owner can still be handed over; the details cannot change.
    fireEvent.click(within(detail).getByRole("tab", { name: /^Overview/ }));
    const form = await within(detail).findByRole("form", { name: "Edit Web app test" });
    expect(within(form).getByLabelText("Name")).toHaveProperty("disabled", true);
    expect(within(form).getByLabelText("Description")).toHaveProperty("disabled", true);
    expect(within(form).getByLabelText("Owner")).toHaveProperty("disabled", false);
  });
});
