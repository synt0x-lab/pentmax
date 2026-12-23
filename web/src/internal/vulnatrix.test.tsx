import { QueryClient, QueryClientProvider } from "@tanstack/react-query";
import { fireEvent, render, screen, within } from "@testing-library/react";
import { describe, expect, it, vi } from "vitest";
import { bodiesOf, json, problem, stubApi, type Handler } from "../shared/test-api";
import type { VulnatrixItem, VulnatrixPreview } from "./api/client";
import { VulnatrixImport, vulnatrixErrorMessage } from "./vulnatrix";

const base = "/api/internal/library/vulnatrix";
const tID = "0190a5e4-7b1c-7d2e-8f3a-1234567890c1";
const payload = '<img src=x onerror="alert(1)">';
const text = { title: "Title", description: "Description", impact: "Impact", recommendation: "Fix", references: "Refs" };
const note = { cwe: 79, cwe_unknown: false, cwe_rationale: "", cwe_related: [] };
const cwe = { id: 79, name: "Cross-site Scripting", warnings: [] };

const item = (id: string, status: VulnatrixItem["status"], more: Partial<VulnatrixItem> = {}): VulnatrixItem => ({
  id,
  status,
  text: { ...text, title: `Title of ${id}` },
  cwe,
  note,
  changes: [],
  source_changed: false,
  ...more,
});

const template = { id: tID, version: 4, release: "0.1.0", severity: "high", text, cwe } as const;

const preview: VulnatrixPreview = {
  version: "0.2.0",
  cwe_version: "5.0",
  pinned_cwe_version: "5.0",
  checksums_sha256: "ab".repeat(32),
  verify_command: "cosign verify-blob SHA256SUMS",
  items: [
    item("VX-NEW-01", "new", { text: { ...text, title: payload, description: payload } }),
    item("VX-NEW-02", "new", {
      cwe: { id: 693, name: "Protection Mechanism Failure", warnings: ["discouraged"] },
      note: { ...note, cwe: 693, cwe_rationale: "No entry fits better." },
    }),
    item("VX-CHG-01", "changed", { template, changes: ["impact"], text: { ...text, impact: "New impact" }, source_changed: true }),
    item("VX-LOC-01", "local_edit", { template: { ...template, cwe: { ...cwe, id: 80 } }, changes: ["cwe"] }),
    item("VX-RET-01", "retire", { template, changes: ["retired"], retired: { since: "0.2.0", reason: "Merged.", replaced_by: "VX-NEW-01" } }),
    item("VX-OLD-01", "unchanged", { template }),
    item("VX-DRA-01", "not_approved"),
  ],
};

function openImport(handlers: Record<string, Handler> = {}, first: VulnatrixPreview = preview) {
  const onDone = vi.fn();
  const fetchMock = stubApi({ [`POST ${base}/preview`]: () => json(200, first), ...handlers });
  const { container } = render(
    <QueryClientProvider client={new QueryClient({ defaultOptions: { queries: { retry: false } } })}>
      <VulnatrixImport onDone={onDone} onCancel={vi.fn()} />
    </QueryClientProvider>,
  );
  for (const [name, content] of [
    ["vulnatrix.json", "{}\n"],
    ["vulnatrix.schema.json", "é"],
    ["SHA256SUMS", "x"],
  ] as const) {
    fireEvent.change(screen.getByLabelText(name), { target: { files: [new File([content], name)] } });
  }
  // Not a click: jsdom does not see the files in its check of the required fields.
  fireEvent.submit(screen.getByRole("form", { name: "Import from Vulnatrix" }));
  return { fetchMock, onDone, container };
}

const row = (name: RegExp) => screen.getByRole("listitem", { name });
const choice = (name: RegExp) => within(row(name)).getByRole<HTMLInputElement>("checkbox");

describe("import from Vulnatrix", () => {
  it("sends the bytes of the files and shows what would change as text", async () => {
    const { fetchMock, container } = openImport();
    await screen.findByRole("heading", { name: "Vulnatrix 0.2.0: 7 findings" });
    expect(await bodiesOf(fetchMock, `POST ${base}/preview`)).toEqual([{ dataset: "e30K", schema: "w6k=", checksums: "eA==" }]);
    expect(container.querySelector("img")).toBeNull();
    expect(screen.getByLabelText("Command").textContent).toBe("cosign verify-blob SHA256SUMS");
    expect(screen.getByLabelText("SHA-256 of SHA256SUMS").textContent).toBe("ab".repeat(32));
    // Everything is chosen except what was edited here.
    expect([/VX-NEW-01/, /VX-NEW-02/, /VX-CHG-01/, /VX-RET-01/, /VX-LOC-01/].map((r) => choice(r).checked)).toEqual([true, true, true, true, false]);
    // The edited group has no way to choose all of it.
    expect(within(screen.getByRole("region", { name: "Edited here" })).queryByRole("button", { name: "Choose all" })).toBeNull();
    expect(row(/VX-LOC-01/).textContent).toContain("CWE now: CWE-80, in the release: CWE-79");
    expect(row(/VX-CHG-01/).textContent).toContain("New impact");
    expect(row(/VX-RET-01/).textContent).toContain("Replaced by VX-NEW-01.");
    // What cannot be chosen is listed without a checkbox.
    expect(screen.getByText("Not reviewed by Vulnatrix (1)")).toBeDefined();
    expect(screen.queryByRole("checkbox", { name: /VX-DRA-01/ })).toBeNull();
  });

  it("shows the reason for a CWE next to its warning", async () => {
    openImport();
    await screen.findByRole("heading", { name: /^Vulnatrix 0.2.0/ });
    const warning = within(row(/VX-NEW-02/)).getByText(/MITRE discourages/);
    expect(warning.textContent).toContain("Chosen on purpose by Vulnatrix: No entry fits better.");
    expect(within(row(/VX-NEW-01/)).queryByText(/MITRE/)).toBeNull();
  });

  it("needs a severity for every new finding and sends the decisions", async () => {
    const { fetchMock, onDone } = openImport({
      [`POST ${base}/import`]: () => json(200, { created: 2, updated: 1, overwritten: 1, retired: 0, confirmed: 1 }),
    });
    await screen.findByRole("heading", { name: /^Vulnatrix 0.2.0/ });
    fireEvent.change(screen.getByLabelText("Severity of VX-NEW-01"), { target: { value: "critical" } });
    fireEvent.click(screen.getByRole("button", { name: "Import 4 chosen" }));
    expect((await screen.findByRole("alert")).textContent).toBe("Give a severity to: VX-NEW-02.");
    expect(await bodiesOf(fetchMock, `POST ${base}/import`)).toEqual([]);

    // Several at once, without touching the one that has a severity.
    fireEvent.change(screen.getByLabelText("Severity for several findings"), { target: { value: "low" } });
    fireEvent.click(screen.getByRole("button", { name: "Set where missing" }));
    fireEvent.click(choice(/VX-RET-01/));
    fireEvent.click(choice(/VX-LOC-01/));
    expect(screen.getByText("1 of your own edits will be lost.")).toBeDefined();
    fireEvent.click(screen.getByRole("checkbox", { name: /Verified OK/ }));
    fireEvent.click(screen.getByRole("button", { name: "Import 4 chosen" }));
    await vi.waitFor(() => {
      expect(onDone).toHaveBeenCalledWith("Vulnatrix 0.2.0 was imported. Templates: 2 added, 1 updated, 1 overwritten, 1 already up to date.");
    });
    expect(await bodiesOf(fetchMock, `POST ${base}/import`)).toEqual([
      {
        files: { dataset: "e30K", schema: "w6k=", checksums: "eA==" },
        signature_confirmed: true,
        items: [
          { id: "VX-NEW-01", action: "create", severity: "critical" },
          { id: "VX-NEW-02", action: "create", severity: "low" },
          { id: "VX-CHG-01", action: "update", template_version: 4 },
          { id: "VX-LOC-01", action: "overwrite", template_version: 4 },
        ],
      },
    ]);
  });

  it("makes the preview again when templates changed in the meantime", async () => {
    let previews = 0;
    const changed = { ...preview, items: [item("VX-CHG-01", "local_edit", { template: { ...template, version: 5 }, changes: ["impact"] })] };
    openImport(
      {
        [`POST ${base}/preview`]: () => json(200, previews++ === 0 ? { ...preview, items: preview.items.slice(2, 3) } : changed),
        [`POST ${base}/import`]: () => problem(409, "import_stale", { fields: [{ field: "VX-CHG-01", reason: "changed" }] }),
      },
      preview,
    );
    fireEvent.click(await screen.findByRole("button", { name: "Import 1 chosen" }));
    expect((await screen.findByRole("alert")).textContent).toContain("templates changed since the preview (VX-CHG-01)");
    expect(choice(/VX-CHG-01/).checked).toBe(false);
  });

  it("warns about another CWE List and a CWE it does not have", async () => {
    const full = item("VX-NEW-01", "new", { note: { ...note, cwe: 99999, cwe_unknown: true } });
    const withoutCWE = Object.fromEntries(Object.entries(full).filter(([k]) => k !== "cwe")) as unknown as VulnatrixItem;
    openImport({}, { ...preview, cwe_version: "5.1", items: [withoutCWE] });
    expect(await screen.findByText(/checked against CWE 5.1, this Pentmax version knows CWE 5.0/)).toBeDefined();
    expect(row(/VX-NEW-01/).textContent).toContain("CWE-99999 is not in the CWE List");
  });

  it("explains refused files and decisions", () => {
    const p = { status: 400, violations: [] };
    expect(vulnatrixErrorMessage({ ...p, code: "release_invalid", field: "vulnatrix.json", reason: "mismatch" })).toContain(
      "vulnatrix.json does not match its line in SHA256SUMS",
    );
    expect(
      vulnatrixErrorMessage({ ...p, code: "release_invalid", field: "vulnatrix.json", reason: "invalid", fields: [{ field: "findings[3].title", reason: "invalid" }] }),
    ).toContain("(findings[3].title)");
    expect(vulnatrixErrorMessage({ ...p, code: "decisions_invalid", fields: [{ field: "VX-A-01", reason: "severity_required" }] })).toBe(
      "Nothing was imported: VX-A-01 needs a severity.",
    );
    expect(vulnatrixErrorMessage({ ...p, status: 413, code: undefined })).toContain("too large");
  });
});
