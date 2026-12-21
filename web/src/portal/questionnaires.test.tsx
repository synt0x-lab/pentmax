import { QueryClient, QueryClientProvider } from "@tanstack/react-query";
import { createMemoryHistory, RouterProvider } from "@tanstack/react-router";
import { fireEvent, render, screen } from "@testing-library/react";
import { describe, expect, it } from "vitest";
import { bodiesOf, json, problem, stubApi, type Handler } from "../shared/test-api";
import { createPortalRouter } from "./router";

const gID = "0190a5e4-7b1c-7d2e-8f3a-1234567890e1";
const qID = "0190a5e4-7b1c-7d2e-8f3a-123456789b01";
const t = "2026-11-17T09:00:00Z";
const base = `/api/portal/engagements/${gID}/questionnaires`;

const schema = {
  title: "Web test",
  type: "object",
  additionalProperties: false,
  required: ["env"],
  properties: {
    apps: {
      title: "Applications",
      type: "array",
      items: { type: "string", maxLength: 2048 },
      maxItems: 10,
      "x-pentmax-scope": { type: "url", in_scope: true },
    },
    env: { title: "Environment", type: "string", enum: ["Production", "Staging"] },
  },
};
const open = {
  id: qID,
  title: "Web test",
  state: "open",
  editable: true,
  sent_at: t,
  version: 2,
  schema,
  answers: { apps: ["https://a.test/"] },
};

function renderAt(path: string, handlers: Record<string, Handler>) {
  const fetchMock = stubApi({
    "GET /api/portal/session": () =>
      json(200, { user: { email: "carol@client.test", display_name: "Carol" }, state: "full", password_change_required: false }),
    ...handlers,
  });
  const router = createPortalRouter(createMemoryHistory({ initialEntries: [path] }));
  render(
    <QueryClientProvider client={new QueryClient({ defaultOptions: { queries: { retry: false } } })}>
      <RouterProvider router={router} />
    </QueryClientProvider>,
  );
  return fetchMock;
}

function ifMatchOf(fetchMock: ReturnType<typeof stubApi>, key: string): (string | null)[] {
  return fetchMock.mock.calls
    .map((c) => c[0])
    .filter((r) => `${r.method} ${new URL(r.url).pathname}` === key)
    .map((r) => r.headers.get("If-Match"));
}

describe("portal questionnaires", () => {
  it("lists the questionnaires of an engagement", async () => {
    renderAt(`/portal/engagements/${gID}`, {
      [`GET /api/portal/engagements/${gID}`]: () => json(200, { id: gID, name: "Web 2026", state: "scoping", state_changed_at: t }),
      [`GET ${base}`]: () => json(200, { questionnaires: [{ ...open, answered_at: t }] }),
    });
    const link = await screen.findByRole("link", { name: "Web test" });
    expect(link.getAttribute("href")).toBe(`/portal/engagements/${gID}/questionnaires/${qID}`);
    expect(screen.getByText("Draft saved")).toBeDefined();
  });

  it("saves a draft with the version it was loaded at", async () => {
    const fetchMock = renderAt(`/portal/engagements/${gID}/questionnaires/${qID}`, {
      [`GET ${base}/${qID}`]: () => json(200, open),
      [`PUT ${base}/${qID}/answers`]: () => json(200, { ...open, version: 3 }),
      [`GET ${base}`]: () => json(200, { questionnaires: [open] }),
    });
    const apps = await screen.findByLabelText(/^Applications/);
    expect((apps as HTMLTextAreaElement).value).toBe("https://a.test/");
    fireEvent.change(apps, { target: { value: "https://a.test/\nhttps://b.test/" } });
    fireEvent.click(screen.getByRole("button", { name: "Save draft" }));
    expect((await screen.findByRole("status")).textContent).toBe("Your answers were saved. You can continue later.");
    fireEvent.click(screen.getByRole("button", { name: "Save draft" }));
    await screen.findByRole("status");
    expect(await bodiesOf(fetchMock, `PUT ${base}/${qID}/answers`)).toEqual([
      { answers: { apps: ["https://a.test/", "https://b.test/"] } },
      { answers: { apps: ["https://a.test/", "https://b.test/"] } },
    ]);
    // The second save carries the version the first one returned.
    expect(ifMatchOf(fetchMock, `PUT ${base}/${qID}/answers`)).toEqual(['"2"', '"3"']);
  });

  it("explains the rate limit on saving", async () => {
    renderAt(`/portal/engagements/${gID}/questionnaires/${qID}`, {
      [`GET ${base}/${qID}`]: () => json(200, open),
      [`PUT ${base}/${qID}/answers`]: () => problem(429, "rate_limited"),
      [`GET ${base}`]: () => json(200, { questionnaires: [open] }),
    });
    await screen.findByLabelText(/^Applications/);
    fireEvent.click(screen.getByRole("button", { name: "Save draft" }));
    expect((await screen.findByRole("alert")).textContent).toContain("Too many changes in a short time.");
  });

  it("marks the answers the server refused on submission", async () => {
    renderAt(`/portal/engagements/${gID}/questionnaires/${qID}`, {
      [`GET ${base}/${qID}`]: () => json(200, open),
      [`POST ${base}/${qID}/submit`]: () =>
        problem(400, "invalid_answers", { fields: [{ field: "env", reason: "required" }] }),
    });
    fireEvent.click(await screen.findByRole("button", { name: "Submit answers" }));
    expect((await screen.findByRole("alert")).textContent).toBe(
      "Some answers need your attention; see the marked questions.",
    );
    expect(screen.getByLabelText(/^Environment/).getAttribute("aria-invalid")).toBe("true");
    expect(screen.getByText("This question must be answered.")).toBeDefined();
  });

  it("explains a concurrent change and loads the other version", async () => {
    let version = 2;
    const fetchMock = renderAt(`/portal/engagements/${gID}/questionnaires/${qID}`, {
      [`GET ${base}/${qID}`]: () => json(200, { ...open, version, answers: version === 2 ? open.answers : { env: "Production" } }),
      [`PUT ${base}/${qID}/answers`]: () => {
        version = 5;
        return problem(412, "version_mismatch");
      },
    });
    fireEvent.click(await screen.findByRole("button", { name: "Save draft" }));
    expect((await screen.findByRole("alert")).textContent).toContain("Someone else from your organization changed");
    fireEvent.click(screen.getByRole("button", { name: "Load the current answers" }));
    await screen.findByDisplayValue("Production");
    expect(fetchMock.mock.calls.length).toBeGreaterThan(2);
  });

  it("submits and then shows the answers read-only", async () => {
    let submitted = false;
    renderAt(`/portal/engagements/${gID}/questionnaires/${qID}`, {
      [`GET ${base}/${qID}`]: () =>
        json(
          200,
          submitted
            ? { ...open, state: "submitted", editable: false, submitted_at: t, version: 3, answers: { env: "Staging" } }
            : { ...open, return_reason: "Please choose the environment." },
        ),
      [`POST ${base}/${qID}/submit`]: () => {
        submitted = true;
        return json(200, { ...open, state: "submitted", editable: false, version: 3 });
      },
      [`GET ${base}`]: () => json(200, { questionnaires: [] }),
    });
    expect(await screen.findByText("Please choose the environment.")).toBeDefined();
    fireEvent.change(screen.getByLabelText(/^Environment/), { target: { value: "Staging" } });
    fireEvent.click(screen.getByRole("button", { name: "Submit answers" }));
    expect(await screen.findByText(/^Submitted on /)).toBeDefined();
    expect(screen.getByText("Staging")).toBeDefined();
    expect(screen.queryByRole("button", { name: "Submit answers" })).toBeNull();
  });
});
