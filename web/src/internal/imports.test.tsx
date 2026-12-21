import { QueryClient, QueryClientProvider } from "@tanstack/react-query";
import { fireEvent, render, screen, within } from "@testing-library/react";
import { describe, expect, it } from "vitest";
import { json, problem, stubApi, type Handler } from "../shared/test-api";
import { ImportsSection, importErrorMessage } from "./imports";

const gID = "0190a5e4-7b1c-7d2e-8f3a-1234567890e1";
const iID = "0190a5e4-7b1c-7d2e-8f3a-123456789f11";
const base = `/api/internal/engagements/${gID}/imports`;

const summary = {
  id: iID,
  tool: "nessus",
  filename: "scan.nessus",
  finding_count: 3,
  host_count: 2,
  created_by: { id: "0190a5e4-7b1c-7d2e-8f3a-123456789f02", display_name: "Pete" },
  created_at: "2026-11-27T09:00:00Z",
  expires_at: "2026-11-28T09:00:00Z",
};

const preview = {
  import: summary,
  findings: [
    { title: "Nessus Scan Information", severity: "info", assets: [], extra_assets: 0, existing: false, selected: false },
    {
      title: "SSL Certificate Cannot Be Trusted",
      severity: "medium",
      assets: [
        { type: "ip", value: "192.0.2.20", ports: "443", coverage: "not_in_scope" },
        { type: "ip", value: "192.0.2.21", ports: "443", coverage: "in_scope" },
      ],
      extra_assets: 0,
      existing: false,
      selected: true,
    },
    {
      title: "Odd plugin",
      severity: "unknown",
      assets: [],
      extra_assets: 0,
      problem: { field: "severity", reason: "unknown_severity" },
      existing: false,
      selected: false,
    },
  ],
  hosts: [
    { type: "ip", value: "192.0.2.20", ports: "", coverage: "not_in_scope", exists: false },
    { type: "ip", value: "192.0.2.21", ports: "", coverage: "in_scope", exists: true },
  ],
  skipped_assets: 0,
};

function renderImports(handlers: Record<string, Handler> = {}) {
  const fetchMock = stubApi({
    [`GET ${base}`]: () => json(200, { items: [summary], max_bytes: 1024 * 1024 }),
    [`GET ${base}/${iID}`]: () => json(200, preview),
    ...handlers,
  });
  render(
    <QueryClientProvider client={new QueryClient({ defaultOptions: { queries: { retry: false } } })}>
      <ImportsSection engagementId={gID} />
    </QueryClientProvider>,
  );
  return fetchMock;
}

function requestsTo(fetchMock: ReturnType<typeof stubApi>, key: string): Request[] {
  return fetchMock.mock.calls.map((c) => c[0]).filter((r) => `${r.method} ${new URL(r.url).pathname}` === key);
}

async function openReview() {
  fireEvent.click(await screen.findByRole("button", { name: "Review" }));
  return screen.findByRole("region", { name: "Import scan.nessus" });
}

describe("imports section", () => {
  it("uploads a raw file and opens its preview", async () => {
    const fetchMock = renderImports({ [`POST ${base}`]: () => json(201, preview) });
    await screen.findByText(/3 findings, 2 hosts/);
    fireEvent.change(screen.getByLabelText("Import scan results"), {
      target: { files: [new File(["<NessusClientData_v2/>"], "scan.nessus")] },
    });
    const region = await screen.findByRole("region", { name: "Import scan.nessus" });
    const [req] = requestsTo(fetchMock, `POST ${base}`);
    expect(new URL(req?.url ?? "").searchParams.get("filename")).toBe("scan.nessus");
    expect(req?.headers.get("Content-Type")).toBe("application/octet-stream");
    expect(within(region).getByRole("checkbox", { name: "Create SSL Certificate Cannot Be Trusted" })).toHaveProperty("checked", true);
  });

  it("explains a refused file with its line", async () => {
    renderImports({ [`POST ${base}`]: () => problem(422, "import_invalid", { rows: [{ row: 12, field: "file", reason: "malformed" }] }) });
    await screen.findByText(/3 findings, 2 hosts/);
    fireEvent.change(screen.getByLabelText("Import scan results"), { target: { files: [new File(["<x"], "a.xml")] } });
    const alert = await screen.findByRole("alert");
    expect(alert.textContent).toContain("is not well-formed XML");
    expect(alert.textContent).toContain("(line 12)");
  });

  it("preselects importable issues and keeps others unchosen", async () => {
    renderImports();
    const region = await openReview();
    expect(within(region).getByRole("checkbox", { name: "Create Nessus Scan Information" })).toHaveProperty("checked", false);
    const odd = within(region).getByRole("checkbox", { name: "Create Odd plugin" });
    expect(odd).toHaveProperty("disabled", true);
    expect(within(region).getByText(/Cannot be imported/)).toBeDefined();
    expect(within(region).getByText("1 in scope, 1 not in scope")).toBeDefined();
    // A host the scope lists cannot be chosen.
    const hosts = within(region).getAllByRole("checkbox").filter((c) => c.closest("fieldset")?.textContent.includes("Add hosts"));
    expect(hosts.map((h) => (h as HTMLInputElement).disabled)).toEqual([false, true]);
    expect(within(region).getByRole("button", { name: "Apply: 1 findings, 0 hosts" })).toBeDefined();
  });

  it("applies the choice and asks to acknowledge scope warnings", async () => {
    let calls = 0;
    const fetchMock = renderImports({
      [`POST ${base}/${iID}/apply`]: () => {
        calls++;
        return calls === 1
          ? problem(409, "preconditions_unmet", { warnings: ["asset.not_in_scope"] })
          : json(200, { finding_ids: ["0190a5e4-7b1c-7d2e-8f3a-123456789f21"], scope_items_added: 1 });
      },
    });
    const region = await openReview();
    const [hostBox] = within(region)
      .getAllByRole("checkbox")
      .filter((c) => c.parentElement?.textContent === "192.0.2.20");
    if (hostBox === undefined) {
      throw new Error("no checkbox for 192.0.2.20");
    }
    fireEvent.click(hostBox);
    fireEvent.change(within(region).getByRole("combobox", { name: "Scope of 192.0.2.20" }), { target: { value: "out" } });
    fireEvent.click(within(region).getByRole("button", { name: "Apply: 1 findings, 1 hosts" }));

    const form = await screen.findByRole("form", { name: "Acknowledge scope warnings" });
    fireEvent.click(within(form).getByRole("checkbox"));
    fireEvent.change(within(form).getByLabelText(/Reason/), { target: { value: "Client confirmed by phone" } });
    fireEvent.click(within(form).getByRole("button", { name: "Continue despite the warnings" }));

    expect((await screen.findByRole("status")).textContent).toBe("1 draft findings created, 1 scope items added.");
    const reqs = requestsTo(fetchMock, `POST ${base}/${iID}/apply`);
    expect(reqs).toHaveLength(2);
    expect(await reqs[0]?.json()).toEqual({ findings: [1], hosts: [{ index: 0, in_scope: false }] });
    expect(await reqs[1]?.json()).toEqual({
      findings: [1],
      hosts: [{ index: 0, in_scope: false }],
      acknowledge: ["asset.not_in_scope"],
      reason: "Client confirmed by phone",
    });
  });

  it("discards an import", async () => {
    const fetchMock = renderImports({ [`DELETE ${base}/${iID}`]: () => json(204, null) });
    const region = await openReview();
    fireEvent.click(within(region).getByRole("button", { name: "Discard import" }));
    expect((await screen.findByRole("status")).textContent).toBe("The import was discarded.");
    expect(requestsTo(fetchMock, `DELETE ${base}/${iID}`)).toHaveLength(1);
  });

  it("explains other refusals", () => {
    expect(importErrorMessage({ status: 503, code: "import_busy", violations: [] })).toContain("Another import");
    expect(importErrorMessage({ status: 409, code: "too_many_records", violations: [] })).toContain("5 pending imports");
    expect(importErrorMessage({ status: 400, code: "invalid_field", field: "hosts[0]", reason: "duplicate", violations: [] })).toContain(
      "already in the scope",
    );
    expect(importErrorMessage({ status: 413, code: undefined, violations: [] }, 1024 * 1024)).toBe(
      "The file is larger than the import limit of 1.0 MiB.",
    );
  });
});
