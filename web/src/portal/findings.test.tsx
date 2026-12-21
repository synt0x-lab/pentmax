import { QueryClient, QueryClientProvider } from "@tanstack/react-query";
import { fireEvent, render, screen, within } from "@testing-library/react";
import { describe, expect, it } from "vitest";
import { bodiesOf, json, problem, stubApi, type Handler } from "../shared/test-api";
import type { PortalFinding, PortalFindingSummary } from "./api/client";
import { PortalFindings } from "./findings";

const gID = "0190a5e4-7b1c-7d2e-8f3a-1234567890e1";
const fID = "0190a5e4-7b1c-7d2e-8f3a-1234567890f1";
const base = `/api/portal/engagements/${gID}/findings`;
const t = "2026-11-20T09:00:00Z";

const summary: PortalFindingSummary = {
  id: fID,
  ref: 1,
  title: "SQL injection",
  severity: "high",
  report_number: 2,
  remediation_status: "open",
  version: 3,
  writable: true,
};
const detail: PortalFinding = {
  ...summary,
  events: [
    { id: "0190a5e4-7b1c-7d2e-8f3a-1234567890a1", from: "open", to: "fix_reported", note: "Patched.", by_team: false, by: "Carol", created_at: t },
    { id: "0190a5e4-7b1c-7d2e-8f3a-1234567890a2", from: "fix_reported", to: "open", note: "Still open.", by_team: true, created_at: t },
  ],
};

function renderFindings(handlers: Record<string, Handler>, d: PortalFinding = detail) {
  const fetchMock = stubApi({
    [`GET ${base}`]: () => json(200, { findings: [summary] }),
    [`GET ${base}/${fID}`]: () => json(200, d),
    ...handlers,
  });
  render(
    <QueryClientProvider client={new QueryClient({ defaultOptions: { queries: { retry: false } } })}>
      <PortalFindings engagementId={gID} />
    </QueryClientProvider>,
  );
  return fetchMock;
}

async function openRemediation() {
  fireEvent.click(await screen.findByRole("button", { name: "Remediation of finding 1" }));
  return screen.findByRole("form", { name: "Change the remediation status" });
}

describe("portal findings", () => {
  it("lists the published findings and says the details are in the report", async () => {
    renderFindings({});
    expect(await screen.findByText("SQL injection")).toBeDefined();
    expect(screen.getByText(/full\s+description, the impact, the evidence and the recommended fix are in the report/)).toBeDefined();
    expect(screen.getByText("In report version 2")).toBeDefined();
  });

  it("shows the history without the team member's name", async () => {
    renderFindings({});
    await openRemediation();
    const history = screen.getByRole("list", { name: "Remediation history" });
    expect(within(history).getByText(/Carol/)).toBeDefined();
    expect(within(history).getByText(/Testing team/)).toBeDefined();
    expect(within(history).getByText("Still open.")).toBeDefined();
  });

  it("reports a fix with the version", async () => {
    const fetchMock = renderFindings({
      [`POST ${base}/${fID}/remediation`]: () => json(200, { ...detail, remediation_status: "fix_reported", version: 4 }),
    });
    const form = await openRemediation();
    expect(within(form).queryByLabelText("Open")).toBeNull();
    fireEvent.change(within(form).getByRole("textbox"), { target: { value: "Deployed 2.4.1." } });
    fireEvent.click(within(form).getByRole("button", { name: "Save" }));
    expect((await screen.findByRole("status")).textContent).toContain("The remediation status was saved");
    expect(await bodiesOf(fetchMock, `POST ${base}/${fID}/remediation`)).toEqual([{ status: "fix_reported", note: "Deployed 2.4.1." }]);
    const req = fetchMock.mock.calls.map((c) => c[0]).find((r) => r.method === "POST");
    expect(req?.headers.get("If-Match")).toBe('"3"');
  });

  it("explains a refused change", async () => {
    renderFindings({
      [`POST ${base}/${fID}/remediation`]: () => problem(400, "invalid_field", { fields: [{ field: "note", reason: "required" }] }),
    });
    const form = await openRemediation();
    fireEvent.click(within(form).getByLabelText("Risk accepted"));
    // The browser would block the empty required note; the server answers the same.
    within(form).getByRole("textbox").removeAttribute("required");
    fireEvent.click(within(form).getByRole("button", { name: "Save" }));
    expect((await screen.findByRole("alert")).textContent).toBe("The note is required.");
  });

  it("offers no change when the engagement is closed", async () => {
    renderFindings({}, { ...detail, writable: false });
    fireEvent.click(await screen.findByRole("button", { name: "Remediation of finding 1" }));
    expect(await screen.findByText(/the remediation status no longer changes/)).toBeDefined();
    expect(screen.queryByRole("form", { name: "Change the remediation status" })).toBeNull();
  });
});
