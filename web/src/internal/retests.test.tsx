import { QueryClient, QueryClientProvider } from "@tanstack/react-query";
import { fireEvent, render, screen, within } from "@testing-library/react";
import { describe, expect, it } from "vitest";
import { bodiesOf, json, stubApi, type Handler } from "../shared/test-api";
import { RetestsSection, retestErrorMessage } from "./retests";

const gID = "0190a5e4-7b1c-7d2e-8f3a-1234567890e1";
const fID = "0190a5e4-7b1c-7d2e-8f3a-1234567890f1";
const rID = "0190a5e4-7b1c-7d2e-8f3a-1234567890a1";
const base = `/api/internal/engagements/${gID}/retests`;
const t = "2026-11-20T09:00:00Z";
const carol = { id: "0190a5e4-7b1c-7d2e-8f3a-1234567890b1", display_name: "Carol Client" };
const ada = { id: "0190a5e4-7b1c-7d2e-8f3a-1234567890b2", display_name: "Ada" };

const published = [{ id: fID, ref: 1, title: "Stored XSS", severity: "high", remediation_status: "fix_reported" }];

const requested = {
  id: rID,
  number: 1,
  state: "requested",
  note: "Fixed in 2.5.",
  requested_by: carol,
  requested_via: "portal",
  requested_at: t,
  close_reason: "",
  finding_count: 1,
  result_count: 0,
  version: 1,
};

const finding = {
  id: fID,
  ref: 1,
  title: "Stored XSS",
  severity: "high",
  remediation_status: "retest_pending",
  previous_status: "fix_reported",
  note: "",
  evidence_count: 0,
  version: 1,
};

function renderSection(handlers: Record<string, Handler>, state = "remediation") {
  const fetchMock = stubApi(handlers);
  render(
    <QueryClientProvider client={new QueryClient({ defaultOptions: { queries: { retry: false } } })}>
      <RetestsSection engagementId={gID} engagementState={state} />
    </QueryClientProvider>,
  );
  return fetchMock;
}

describe("retests section", () => {
  it("shows the client's request and starts it after acknowledging the warnings", async () => {
    let starts = 0;
    const fetchMock = renderSection({
      [`GET ${base}`]: () => json(200, { items: [requested], published_findings: published }),
      [`GET ${base}/${rID}`]: () => json(200, { ...requested, findings: [{ ...finding, remediation_status: "fix_reported" }] }),
      [`POST ${base}/${rID}/start`]: () => {
        starts++;
        return starts === 1
          ? json(409, { type: "about:blank", title: "Conflict", status: 409, code: "preconditions_unmet", warnings: ["report.not_published"] })
          : json(200, { ...requested, state: "in_progress", findings: [finding] });
      },
    });
    expect(await screen.findByText(/Carol Client \(client, portal\)/)).toBeDefined();
    expect(screen.getByText("Fixed in 2.5.")).toBeDefined();
    // An open round: no new one.
    expect(screen.queryByRole("button", { name: "New retest round" })).toBeNull();
    fireEvent.click(screen.getByRole("button", { name: "Show round 1" }));
    fireEvent.click(await screen.findByRole("button", { name: "Start the retest" }));
    const ack = await screen.findByRole("form", { name: "Warnings for starting the retest" });
    fireEvent.click(within(ack).getByRole("checkbox"));
    fireEvent.change(within(ack).getByRole("textbox"), { target: { value: "Agreed with the client." } });
    fireEvent.click(within(ack).getByRole("button", { name: "Continue despite the warnings" }));
    expect((await screen.findByRole("status")).textContent).toMatch(/The round was started/);
    expect(await bodiesOf(fetchMock, `POST ${base}/${rID}/start`)).toEqual([
      {},
      { acknowledge: ["report.not_published"], reason: "Agreed with the client." },
    ]);
  });

  it("records a result and completes the round only when every finding has one", async () => {
    const inProgress = { ...requested, state: "in_progress", started: { by: ada, at: t } };
    let tested = false;
    const fetchMock = renderSection({
      [`GET ${base}`]: () => json(200, { items: [{ ...inProgress, result_count: tested ? 1 : 0 }], published_findings: published }),
      [`GET ${base}/${rID}`]: () =>
        json(200, {
          ...inProgress,
          result_count: tested ? 1 : 0,
          findings: [tested ? { ...finding, result: "resolved", version: 2, tested: { by: ada, at: t } } : finding],
        }),
      [`PUT ${base}/${rID}/findings/${fID}`]: () => {
        tested = true;
        return json(200, { ...finding, result: "resolved", version: 2 });
      },
      [`GET ${base}/${rID}/findings/${fID}/evidence`]: () => json(200, { items: [], max_bytes: 1024 }),
      [`POST ${base}/${rID}/complete`]: () => json(200, { ...inProgress, state: "completed", findings: [] }),
    });
    fireEvent.click(await screen.findByRole("button", { name: "Show round 1" }));
    const complete = await screen.findByRole("button", { name: "Complete the round" });
    expect((complete as HTMLButtonElement).disabled).toBe(true);
    fireEvent.click(screen.getByRole("button", { name: "Record the result of #1" }));
    const form = screen.getByRole("form", { name: "Result of #1" });
    fireEvent.click(within(form).getByLabelText("Resolved"));
    fireEvent.click(within(form).getByRole("button", { name: "Save result" }));
    expect(await screen.findByText("The result was saved.")).toBeDefined();
    expect(await bodiesOf(fetchMock, `PUT ${base}/${rID}/findings/${fID}`)).toEqual([{ result: "resolved" }]);
    await screen.findByText(/Tested by Ada/);
    fireEvent.click(screen.getByRole("button", { name: "Complete the round" }));
    expect(await screen.findByText(/The round was completed/)).toBeDefined();
  });

  it("creates a round from the published findings", async () => {
    const fetchMock = renderSection({
      [`GET ${base}`]: () => json(200, { items: [], published_findings: published }),
      [`POST ${base}`]: () => json(201, { ...requested, requested_via: "internal", requested_by: ada, findings: [] }),
    });
    fireEvent.click(await screen.findByRole("button", { name: "New retest round" }));
    const form = screen.getByRole("form", { name: "New retest round" });
    fireEvent.click(within(form).getByRole("button", { name: "Create round" }));
    expect((await screen.findByRole("status")).textContent).toMatch(/was created/);
    expect(await bodiesOf(fetchMock, `POST ${base}`)).toEqual([{ finding_ids: [fID] }]);
  });

  it("offers no new round before delivery", async () => {
    renderSection({ [`GET ${base}`]: () => json(200, { items: [], published_findings: published }) }, "testing");
    expect(await screen.findByText("No retest rounds yet.")).toBeDefined();
    expect(screen.queryByRole("button", { name: "New retest round" })).toBeNull();
  });

  it("explains refusals", () => {
    expect(retestErrorMessage({ status: 409, code: "results_missing", violations: [] })).toMatch(/needs a result/);
    expect(retestErrorMessage({ status: 400, code: "invalid_field", field: "note", reason: "unknown_evidence", violations: [] })).toMatch(
      /evidence that does not exist/,
    );
  });
});
