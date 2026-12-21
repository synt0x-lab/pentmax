import { QueryClient, QueryClientProvider } from "@tanstack/react-query";
import { fireEvent, render, screen, within } from "@testing-library/react";
import { describe, expect, it } from "vitest";
import { bodiesOf, json, problem, stubApi, type Handler } from "../shared/test-api";
import { ScopeSection } from "./scope";

const gID = "0190a5e4-7b1c-7d2e-8f3a-1234567890e1";
const netID = "0190a5e4-7b1c-7d2e-8f3a-123456789a01";
const hostID = "0190a5e4-7b1c-7d2e-8f3a-123456789a02";
const t = "2026-11-17T09:00:00Z";
const base = `/api/internal/engagements/${gID}/scope`;

const net = {
  id: netID,
  type: "cidr",
  value: "10.0.0.0/24",
  ports: "",
  in_scope: true,
  notes: "Office LAN",
  version: 1,
  created_at: t,
  updated_at: t,
};
const host = { ...net, id: hostID, type: "ip", value: "10.0.0.9", ports: "22", in_scope: false, notes: "", version: 4 };

function renderScope(handlers: Record<string, Handler> = {}) {
  const fetchMock = stubApi({
    [`GET ${base}`]: () =>
      json(200, {
        items: [net, host],
        warnings: [{ code: "exclusion", in_scope: { id: netID }, out_of_scope: { id: hostID } }],
      }),
    ...handlers,
  });
  render(
    <QueryClientProvider client={new QueryClient({ defaultOptions: { queries: { retry: false } } })}>
      <ScopeSection engagementId={gID} />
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

describe("scope section", () => {
  it("lists items with their scope and the overlap warnings", async () => {
    renderScope();
    const table = await screen.findByRole("table");
    expect(within(table).getByText("10.0.0.0/24")).toBeDefined();
    expect(within(table).getByText("Out")).toBeDefined();
    expect(within(table).getByText("all")).toBeDefined(); // no ports
    const warnings = screen.getByRole("list", { name: "Scope warnings" });
    expect(warnings.textContent).toBe("10.0.0.9 (ports 22) is excluded from the in-scope 10.0.0.0/24.");
  });

  it("adds an item and explains a refused field", async () => {
    const fetchMock = renderScope({
      [`POST ${base}`]: () => problem(400, "invalid_field", { field: "value", reason: "ascii_only" }),
    });
    fireEvent.click(await screen.findByRole("button", { name: "Add scope item" }));
    const form = screen.getByRole("form", { name: "New scope item" });
    fireEvent.change(within(form).getByLabelText(/^Target/), { target: { value: "bücher.example" } });
    fireEvent.change(within(form).getByLabelText(/^Ports/), { target: { value: "443" } });
    fireEvent.change(within(form).getByLabelText("In or out of scope"), { target: { value: "out" } });
    fireEvent.click(within(form).getByRole("button", { name: "Add" }));
    expect((await screen.findByRole("alert")).textContent).toBe(
      "Write international domain names in their xn-- (punycode) form.",
    );
    expect(await bodiesOf(fetchMock, `POST ${base}`)).toEqual([
      { type: "domain", value: "bücher.example", ports: "443", in_scope: false, notes: "" },
    ]);
  });

  it("sends no ports for types without them", async () => {
    const fetchMock = renderScope({ [`POST ${base}`]: () => json(201, { ...net, type: "url" }) });
    fireEvent.click(await screen.findByRole("button", { name: "Add scope item" }));
    const form = screen.getByRole("form", { name: "New scope item" });
    fireEvent.change(within(form).getByLabelText(/^Ports/), { target: { value: "80" } });
    fireEvent.change(within(form).getByLabelText("Type"), { target: { value: "url" } });
    expect(within(form).getByLabelText<HTMLInputElement>(/^Ports/).disabled).toBe(true);
    fireEvent.change(within(form).getByLabelText(/^Target/), { target: { value: "https://app.example.com/" } });
    fireEvent.click(within(form).getByRole("button", { name: "Add" }));
    expect((await screen.findByRole("status")).textContent).toBe("The scope item was added.");
    expect(await bodiesOf(fetchMock, `POST ${base}`)).toEqual([
      { type: "url", value: "https://app.example.com/", ports: "", in_scope: true, notes: "" },
    ]);
  });

  it("edits and deletes with the item's version", async () => {
    const fetchMock = renderScope({
      [`PUT ${base}/${hostID}`]: () => json(200, { ...host, ports: "22,3389", version: 5 }),
      [`DELETE ${base}/${hostID}`]: () => json(204, null),
    });
    fireEvent.click(await screen.findByRole("button", { name: "Edit 10.0.0.9" }));
    const form = screen.getByRole("form", { name: "Edit 10.0.0.9" });
    fireEvent.change(within(form).getByLabelText(/^Ports/), { target: { value: "22,3389" } });
    fireEvent.click(within(form).getByRole("button", { name: "Save" }));
    expect((await screen.findByRole("status")).textContent).toBe("The scope item was saved.");
    expect(ifMatchOf(fetchMock, `PUT ${base}/${hostID}`)).toEqual(['"4"']);

    fireEvent.click(await screen.findByRole("button", { name: "Delete 10.0.0.9" }));
    fireEvent.click(within(screen.getByRole("group", { name: "Delete 10.0.0.9?" })).getByRole("button", { name: "Yes, delete" }));
    expect((await screen.findByRole("status")).textContent).toBe("10.0.0.9 was removed from the scope.");
    expect(ifMatchOf(fetchMock, `DELETE ${base}/${hostID}`)).toEqual(['"4"']);
  });

  it("previews an import before storing it", async () => {
    const csv = "type,value,in_scope\ncidr,192.0.2.5/24,yes\nip,192.0.2.9,no\n";
    const rows = [
      { row: 2, type: "cidr", value: "192.0.2.0/24", ports: "", in_scope: true, notes: "", normalized: true },
      { row: 3, type: "ip", value: "192.0.2.9", ports: "", in_scope: false, notes: "", normalized: false },
    ];
    const fetchMock = renderScope({
      [`POST ${base}/import`]: async (req) => {
        const body = (await req.clone().json()) as { dry_run?: boolean };
        return json(200, {
          applied: body.dry_run !== true,
          rows,
          warnings: [{ code: "exclusion", in_scope: { row: 2 }, out_of_scope: { row: 3 } }],
        });
      },
    });
    fireEvent.click(await screen.findByRole("button", { name: "Import CSV" }));
    const region = screen.getByRole("region", { name: "Import scope items" });
    fireEvent.change(within(region).getByLabelText("Or paste the CSV"), { target: { value: csv } });
    fireEvent.click(within(region).getByRole("button", { name: "Check file" }));
    expect(await within(region).findByText("(normalized)")).toBeDefined();
    expect(within(region).getByRole("list", { name: "Import warnings" }).textContent).toBe(
      "Excluded: line 3 (192.0.2.9) is excluded from line 2 (192.0.2.0/24).",
    );
    fireEvent.click(within(region).getByRole("button", { name: "Import 2 items" }));
    expect((await screen.findByRole("status")).textContent).toBe("2 scope items were imported.");
    expect(await bodiesOf(fetchMock, `POST ${base}/import`)).toEqual([
      { csv, dry_run: true },
      { csv, dry_run: false },
    ]);
  });

  it("lists every invalid line of a refused import", async () => {
    renderScope({
      [`POST ${base}/import`]: () =>
        problem(400, "invalid_rows", {
          rows: [
            { row: 3, field: "type", reason: "unknown_type" },
            { row: 5, field: "value", reason: "range_too_large" },
            { row: 0, field: "file", reason: "scope_full" },
          ],
        }),
    });
    fireEvent.click(await screen.findByRole("button", { name: "Import CSV" }));
    const region = screen.getByRole("region", { name: "Import scope items" });
    fireEvent.change(within(region).getByLabelText("Or paste the CSV"), { target: { value: "x" } });
    fireEvent.click(within(region).getByRole("button", { name: "Check file" }));
    const alert = await within(region).findByRole("alert");
    expect(alert.textContent).toContain("Nothing was imported.");
    const items = within(alert).getAllByRole("listitem").map((li) => li.textContent);
    expect(items[0]).toMatch(/^Line 3: Unknown type/);
    expect(items[1]).toBe("Line 5: An IPv4 range can have at most 65,536 addresses; write larger networks as CIDR.");
    expect(items[2]).toBe("File: The scope list would exceed 5,000 items.");
    expect(within(region).queryByRole("button", { name: /^Import \d/ })).toBeNull();
  });
});
