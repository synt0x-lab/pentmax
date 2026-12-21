import { QueryClient, QueryClientProvider } from "@tanstack/react-query";
import { fireEvent, render, screen, within } from "@testing-library/react";
import { describe, expect, it } from "vitest";
import { bodiesOf, json, stubApi, type Handler } from "../shared/test-api";
import { RemediationSection } from "./remediation";

const gID = "0190a5e4-7b1c-7d2e-8f3a-1234567890e1";
const fID = "0190a5e4-7b1c-7d2e-8f3a-1234567890f1";
const url = `/api/internal/engagements/${gID}/findings/${fID}/remediation`;
const t = "2026-11-20T09:00:00Z";

const remediation = {
  finding_id: fID,
  status: "fix_reported",
  version: 2,
  published: true,
  writable: true,
  events: [
    {
      id: "0190a5e4-7b1c-7d2e-8f3a-1234567890a1",
      from: "open",
      to: "fix_reported",
      note: "Patched in 2.4.1.",
      surface: "portal",
      actor: { id: "0190a5e4-7b1c-7d2e-8f3a-1234567890b1", display_name: "Carol Client" },
      created_at: t,
    },
  ],
};

function renderSection(handlers: Record<string, Handler>, body: unknown = remediation) {
  const fetchMock = stubApi({ [`GET ${url}`]: () => json(200, body), ...handlers });
  render(
    <QueryClientProvider client={new QueryClient({ defaultOptions: { queries: { retry: false } } })}>
      <RemediationSection engagementId={gID} findingId={fID} />
    </QueryClientProvider>,
  );
  return fetchMock;
}

describe("remediation section", () => {
  it("shows the client's fix report and lets the team reopen it", async () => {
    const fetchMock = renderSection({ [`POST ${url}`]: () => json(200, { ...remediation, status: "open", version: 3 }) });
    expect(await screen.findByText(/Carol Client \(client, portal\)/)).toBeDefined();
    const form = screen.getByRole("form", { name: "Change the remediation status" });
    expect(within(form).queryByLabelText("Resolved")).toBeNull();
    fireEvent.click(within(form).getByLabelText("Open"));
    fireEvent.change(within(form).getByRole("textbox"), { target: { value: "Still reproducible." } });
    fireEvent.click(within(form).getByRole("button", { name: "Save" }));
    expect((await screen.findByRole("status")).textContent).toBe("The remediation status was saved.");
    expect(await bodiesOf(fetchMock, `POST ${url}`)).toEqual([{ status: "open", note: "Still reproducible." }]);
    const req = fetchMock.mock.calls.map((c) => c[0]).find((r) => r.method === "POST");
    expect(req?.headers.get("If-Match")).toBe('"2"');
  });

  it("explains that an unpublished finding does not change", async () => {
    renderSection({}, { ...remediation, published: false, events: [], status: "open" });
    expect(await screen.findByText(/No published report contains this finding/)).toBeDefined();
    expect(screen.queryByRole("form", { name: "Change the remediation status" })).toBeNull();
  });
});
