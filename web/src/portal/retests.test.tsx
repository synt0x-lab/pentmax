import { QueryClient, QueryClientProvider } from "@tanstack/react-query";
import { fireEvent, render, screen, within } from "@testing-library/react";
import { describe, expect, it } from "vitest";
import { bodiesOf, json, stubApi, type Handler } from "../shared/test-api";
import { PortalRetests, portalRetestErrorMessage } from "./retests";

const gID = "0190a5e4-7b1c-7d2e-8f3a-1234567890e1";
const f1 = "0190a5e4-7b1c-7d2e-8f3a-1234567890f1";
const f2 = "0190a5e4-7b1c-7d2e-8f3a-1234567890f2";
const rID = "0190a5e4-7b1c-7d2e-8f3a-1234567890a1";
const base = `/api/portal/engagements/${gID}/retests`;
const t = "2026-11-20T09:00:00Z";

const findings = {
  findings: [
    { id: f1, ref: 1, title: "Stored XSS", severity: "high", report_number: 1, remediation_status: "fix_reported", version: 2, writable: true },
    { id: f2, ref: 2, title: "Weak TLS", severity: "low", report_number: 1, remediation_status: "open", version: 1, writable: true },
  ],
};

const completed = {
  id: "0190a5e4-7b1c-7d2e-8f3a-1234567890a0",
  number: 1,
  state: "completed",
  note: "",
  by_team: true,
  requested_at: t,
  closed_at: t,
  close_reason: "",
  version: 3,
  withdrawable: false,
  findings: [{ id: f1, ref: 1, title: "Stored XSS", severity: "high", result: "not_resolved" }],
};

function renderRetests(handlers: Record<string, Handler>, state = "remediation") {
  const fetchMock = stubApi({ [`GET /api/portal/engagements/${gID}/findings`]: () => json(200, findings), ...handlers });
  render(
    <QueryClientProvider client={new QueryClient({ defaultOptions: { queries: { retry: false } } })}>
      <PortalRetests engagementId={gID} engagementState={state} />
    </QueryClientProvider>,
  );
  return fetchMock;
}

describe("portal retests", () => {
  it("shows a completed round's results and requests a new round with the fixed findings preselected", async () => {
    const fetchMock = renderRetests({
      [`GET ${base}`]: () => json(200, { items: [completed] }),
      [`POST ${base}`]: () => json(201, { ...completed, id: rID, number: 2, state: "requested", withdrawable: true }),
    });
    const round = await screen.findByRole("listitem", { name: "Retest 1" });
    expect(within(round).getByText("Not resolved")).toBeDefined();
    expect(within(round).getByText(/by the testing team/)).toBeDefined();
    fireEvent.click(screen.getByRole("button", { name: "Request a retest" }));
    const form = screen.getByRole("form", { name: "Request a retest" });
    expect(within(form).getByRole<HTMLInputElement>("checkbox", { name: /Stored XSS/ }).checked).toBe(true);
    expect(within(form).getByRole<HTMLInputElement>("checkbox", { name: /Weak TLS/ }).checked).toBe(false);
    fireEvent.change(within(form).getByRole("textbox"), { target: { value: "Release 2.5." } });
    fireEvent.click(within(form).getByRole("button", { name: "Request the retest" }));
    expect((await screen.findByRole("status")).textContent).toMatch(/The retest was requested/);
    expect(await bodiesOf(fetchMock, `POST ${base}`)).toEqual([{ finding_ids: [f1], note: "Release 2.5." }]);
  });

  it("says when the closure of the engagement declined a request", async () => {
    const declined = { ...completed, id: rID, number: 2, state: "declined", by_team: false, by: "Carol", findings: [] };
    const withReason = { ...declined, id: "0190a5e4-7b1c-7d2e-8f3a-1234567890a2", number: 3, close_reason: "Next release first." };
    renderRetests({ [`GET ${base}`]: () => json(200, { items: [withReason, declined] }) }, "closed");
    const round = await screen.findByRole("listitem", { name: "Retest 2" });
    expect(within(round).getByText("Declined: the engagement was closed.")).toBeDefined();
    const other = screen.getByRole("listitem", { name: "Retest 3" });
    expect(within(other).queryByText(/engagement was closed/)).toBeNull();
    expect(within(other).getByText(/Next release first/)).toBeDefined();
  });

  it("withdraws an open request and offers no new one meanwhile", async () => {
    const open = { ...completed, id: rID, number: 2, state: "requested", by_team: false, by: "Carol", withdrawable: true, closed_at: undefined };
    const fetchMock = renderRetests({
      [`GET ${base}`]: () => json(200, { items: [open, completed] }),
      [`POST ${base}/${rID}/withdraw`]: () => json(200, { ...open, state: "cancelled", withdrawable: false }),
    });
    const round = await screen.findByRole("listitem", { name: "Retest 2" });
    expect(screen.queryByRole("button", { name: "Request a retest" })).toBeNull();
    fireEvent.click(within(round).getByRole("button", { name: "Withdraw the request" }));
    expect((await screen.findByRole("status")).textContent).toBe("The request was withdrawn.");
    const req = fetchMock.mock.calls.map((c) => c[0]).find((r) => r.method === "POST");
    expect(req?.headers.get("If-Match")).toBe('"3"');
  });

  it("offers no request before delivery", async () => {
    renderRetests({ [`GET ${base}`]: () => json(200, { items: [] }) }, "testing");
    expect(await screen.findByText("No retest has been requested yet.")).toBeDefined();
    expect(screen.queryByRole("button", { name: "Request a retest" })).toBeNull();
  });

  it("explains refusals", () => {
    expect(portalRetestErrorMessage({ status: 409, code: "retest_open", violations: [] })).toMatch(/already requested/);
    expect(portalRetestErrorMessage({ status: 400, code: "invalid_field", fields: [{ field: "note", reason: "too_long" }], violations: [] })).toMatch(
      /longer than 2000/,
    );
  });
});
