import { QueryClient, QueryClientProvider } from "@tanstack/react-query";
import { fireEvent, render, screen, within } from "@testing-library/react";
import { describe, expect, it } from "vitest";
import { bodiesOf, json, problem, stubApi, type Handler } from "../shared/test-api";
import type { Engagement } from "./api/client";
import { LifecycleSection, lifecycleErrorMessage, transitionLabel, warningText } from "./lifecycle";

const gID = "0190a5e4-7b1c-7d2e-8f3a-1234567890e1";
const peteID = "0190a5e4-7b1c-7d2e-8f3a-1234567890b1";
const base = `/api/internal/engagements/${gID}`;
const t = "2026-11-17T09:00:00Z";

const engagement: Engagement = {
  id: gID,
  name: "Web app test",
  description: "",
  client: { id: "0190a5e4-7b1c-7d2e-8f3a-1234567890c1", name: "ACME Ltd" },
  owner: { id: peteID, display_name: "Pete" },
  report_locale: "en",
  state: "scoping",
  state_changed_at: t,
  transitions: ["ready", "cancelled"],
  team: [],
  version: 4,
  created_at: t,
  updated_at: t,
};

const event = {
  id: "0190a5e4-7b1c-7d2e-8f3a-1234567890d1",
  kind: "transition",
  from: "draft",
  to: "scoping",
  warnings: [],
  reason: "",
  actor: { id: peteID, display_name: "Pete" },
  at: t,
};

function renderLifecycle(g: Engagement, handlers: Record<string, Handler> = {}, canPurge = false) {
  const fetchMock = stubApi({
    [`GET ${base}/timeline`]: () => json(200, { items: [event] }),
    ...handlers,
  });
  render(
    <QueryClientProvider client={new QueryClient({ defaultOptions: { queries: { retry: false } } })}>
      <LifecycleSection engagement={g} canPurge={canPurge} />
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

describe("lifecycle section", () => {
  it("shows the state, the offered transitions and the timeline", async () => {
    renderLifecycle(engagement);
    expect(screen.getByText("Scoping")).toBeDefined();
    expect(screen.getByRole("button", { name: "Move to Ready" })).toBeDefined();
    expect(screen.getByRole("button", { name: "Cancel engagement" })).toBeDefined();
    const timeline = await screen.findByRole("list", { name: "Timeline" });
    expect(within(timeline).getByText("Draft → Scoping")).toBeDefined();
    expect(within(timeline).getByText(/by Pete/)).toBeDefined();
    // Not closed or cancelled, and not an admin: no purge.
    expect(screen.queryByRole("form", { name: "Purge engagement" })).toBeNull();
  });

  it("asks for every warning and a reason, then repeats the transition", async () => {
    let calls = 0;
    const fetchMock = renderLifecycle(engagement, {
      [`POST ${base}/transitions`]: () => {
        calls++;
        return calls === 1
          ? json(409, { status: 409, code: "preconditions_unmet", warnings: ["scope.empty", "testing_window.missing"] })
          : json(200, { ...engagement, state: "ready" });
      },
    });
    fireEvent.click(screen.getByRole("button", { name: "Move to Ready" }));
    const form = await screen.findByRole("form", { name: "Warnings for Ready" });
    const submit = within(form).getByRole("button", { name: "Continue despite the warnings" });
    expect(within(form).getByText(warningText("scope.empty"))).toBeDefined();

    // Disabled until every warning is ticked and a reason is given.
    fireEvent.click(within(form).getByRole("checkbox", { name: /scope\.empty/ }));
    expect(submit.hasAttribute("disabled")).toBe(true);
    fireEvent.click(within(form).getByRole("checkbox", { name: /testing_window\.missing/ }));
    expect(submit.hasAttribute("disabled")).toBe(true);
    fireEvent.change(within(form).getByLabelText(/Reason/), { target: { value: "Scope arrives on Monday" } });
    expect(submit.hasAttribute("disabled")).toBe(false);
    fireEvent.click(submit);

    expect((await screen.findByRole("status")).textContent).toBe("The engagement is now in Ready.");
    expect(await bodiesOf(fetchMock, `POST ${base}/transitions`)).toEqual([
      { to: "ready" },
      { to: "ready", acknowledge: ["scope.empty", "testing_window.missing"], reason: "Scope arrives on Monday" },
    ]);
    expect(ifMatchOf(fetchMock, `POST ${base}/transitions`)).toEqual(['"4"', '"4"']);
    expect(screen.queryByRole("form", { name: "Warnings for Ready" })).toBeNull();
  });

  it("explains a transition that is no longer possible", async () => {
    renderLifecycle(engagement, {
      [`POST ${base}/transitions`]: () => problem(409, "invalid_transition"),
    });
    fireEvent.click(screen.getByRole("button", { name: "Cancel engagement" }));
    expect((await screen.findByRole("alert")).textContent).toContain("cannot move into this state");
  });

  it("purges a closed engagement after the name and the password", async () => {
    let calls = 0;
    const fetchMock = renderLifecycle(
      { ...engagement, state: "closed", transitions: [] },
      {
        [`POST ${base}/purge`]: () => {
          calls++;
          return calls === 1 ? problem(403, "reauthentication_required") : json(200, { ...engagement, state: "purged" });
        },
        "POST /api/internal/session/reauthenticate": () => json(204, null),
      },
      true,
    );
    const form = await screen.findByRole("form", { name: "Purge engagement" });
    const purge = within(form).getByRole("button", { name: "Purge permanently" });
    fireEvent.change(within(form).getByLabelText(/Type the engagement name/), { target: { value: "Web app" } });
    expect(purge.hasAttribute("disabled")).toBe(true);
    fireEvent.change(within(form).getByLabelText(/Type the engagement name/), { target: { value: "Web app test" } });
    fireEvent.click(purge);

    const dialog = await screen.findByRole("dialog");
    fireEvent.change(within(dialog).getByLabelText("Your password"), { target: { value: "correct horse battery" } });
    fireEvent.change(within(dialog).getByLabelText("Authentication code"), { target: { value: "123456" } });
    fireEvent.click(within(dialog).getByRole("button", { name: "Confirm" }));
    await screen.findByRole("form", { name: "Purge engagement" });
    await expect.poll(() => calls).toBe(2);
    expect(await bodiesOf(fetchMock, `POST ${base}/purge`)).toEqual([{ confirm_name: "Web app test" }, { confirm_name: "Web app test" }]);
    expect(ifMatchOf(fetchMock, `POST ${base}/purge`)).toEqual(['"4"', '"4"']);
  });
});

describe("timeline of findings", () => {
  it("names the finding of acknowledged scope warnings, or that it was deleted", async () => {
    const scopeEvent = { ...event, kind: "finding_scope", from: undefined, to: undefined, warnings: ["asset.out_of_scope"], reason: "Shared LB" };
    renderLifecycle(engagement, {
      [`GET ${base}/timeline`]: () =>
        json(200, {
          items: [
            { ...scopeEvent, id: "0190a5e4-7b1c-7d2e-8f3a-1234567890d2", finding: { id: gID, title: "<b>Weak TLS</b>" } },
            { ...scopeEvent, id: "0190a5e4-7b1c-7d2e-8f3a-1234567890d3", finding: {} },
          ],
        }),
    });
    const timeline = await screen.findByRole("list", { name: "Timeline" });
    expect(within(timeline).getByText("Scope warnings of the finding “<b>Weak TLS</b>” acknowledged")).toBeDefined();
    expect(within(timeline).getByText("Scope warnings of a deleted finding acknowledged")).toBeDefined();
    expect(within(timeline).getAllByText(/explicitly out of scope/)).toHaveLength(2);
    expect(timeline.querySelector("b")).toBeNull();
  });

  it("names the report version of a finalization", async () => {
    renderLifecycle(engagement, {
      [`GET ${base}/timeline`]: () =>
        json(200, {
          items: [
            {
              ...event,
              kind: "report_final",
              from: undefined,
              to: undefined,
              report: { id: gID, number: 3 },
              warnings: ["report.findings_not_final"],
              reason: "Informational drafts",
            },
          ],
        }),
    });
    const timeline = await screen.findByRole("list", { name: "Timeline" });
    expect(within(timeline).getByText("Report version 3 was finalized")).toBeDefined();
    expect(within(timeline).getByText("Informational drafts")).toBeDefined();
  });
});

describe("lifecycle texts", () => {
  it("labels transitions and explains errors", () => {
    expect(transitionLabel("closed")).toBe("Close engagement");
    expect(transitionLabel("retest")).toBe("Move to Retest");
    expect(warningText("unknown.code")).toBe("unknown.code");
    const p = { status: 400, code: "invalid_field", violations: [], field: "reason", reason: "required" };
    expect(lifecycleErrorMessage(p)).toContain("Give a reason");
    expect(lifecycleErrorMessage({ ...p, field: "confirm_name", reason: "mismatch" })).toContain("does not match");
    expect(lifecycleErrorMessage({ status: 409, code: "not_purgeable", violations: [] })).toContain("closed or cancelled");
    expect(lifecycleErrorMessage({ status: 404, code: undefined, violations: [] })).toContain("no longer exists");
  });
});
