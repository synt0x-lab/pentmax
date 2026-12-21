import { QueryClient, QueryClientProvider } from "@tanstack/react-query";
import { fireEvent, render, screen, waitFor, within } from "@testing-library/react";
import { describe, expect, it } from "vitest";
import { bodiesOf, json, problem, stubApi, type Handler } from "../shared/test-api";
import {
  checklistErrorMessage,
  checklistFieldMessage,
  ChecklistsSection,
  ChecklistTemplatesPage,
  parseTemplateJSON,
  progressText,
} from "./checklists";

const gID = "0190a5e4-7b1c-7d2e-8f3a-1234567890e1";
const tID = "0190a5e4-7b1c-7d2e-8f3a-123456789a01";
const cID = "0190a5e4-7b1c-7d2e-8f3a-123456789c01";
const i1 = "0190a5e4-7b1c-7d2e-8f3a-123456789d01";
const i2 = "0190a5e4-7b1c-7d2e-8f3a-123456789d02";
const fID = "0190a5e4-7b1c-7d2e-8f3a-123456789f01";
const pete = { id: "0190a5e4-7b1c-7d2e-8f3a-123456789f02", display_name: "Pete" };
const base = `/api/internal/engagements/${gID}/checklists`;

const example = {
  name: "Web application basics (example)",
  sections: [{ title: "Preparation", items: [{ title: "Confirm the scope", ref: "PREP-1", guidance: "Check **twice**." }] }],
};

const templateSummary = {
  id: tID,
  name: "Web",
  description: "",
  item_count: 2,
  version: 3,
  created_at: "2026-11-27T09:00:00Z",
  updated_at: "2026-11-27T09:00:00Z",
};

const template = {
  ...templateSummary,
  sections: [{ title: "Auth", items: [{ title: "Login", ref: "A-1" }, { title: "Logout" }] }],
  created_by: pete,
  updated_by: pete,
};

const counts = { total: 2, open: 1, passed: 1, finding: 0, not_applicable: 0 };

const item = (id: string, title: string, status: string, version: number) => ({
  id,
  section: "Auth",
  title,
  ref: "",
  guidance: id === i1 ? "Try **five** times." : "",
  guidance_doc:
    id === i1
      ? {
          type: "document",
          children: [
            { type: "paragraph", children: [{ type: "text", text: "Try " }, { type: "strong", children: [{ type: "text", text: "five" }] }] },
          ],
        }
      : { type: "document" },
  status,
  note: "",
  findings: [],
  version,
});

const run = {
  id: cID,
  name: "Web",
  template_id: tID,
  template_version: 3,
  created_by: pete,
  created_at: "2026-11-27T09:00:00Z",
  counts,
  items: [item(i1, "Login", "open", 1), item(i2, "Logout", "passed", 2)],
};

function client() {
  return new QueryClient({ defaultOptions: { queries: { retry: false } } });
}

function renderSection(handlers: Record<string, Handler> = {}) {
  const fetchMock = stubApi({
    [`GET ${base}`]: () => json(200, { items: [{ ...run, items: undefined }] }),
    [`GET ${base}/${cID}`]: () => json(200, run),
    [`GET /api/internal/engagements/${gID}/findings`]: () =>
      json(200, {
        items: [{ id: fID, title: "No lockout", severity: "high", status: "draft" }],
        cvss_default_version: "3.1",
      }),
    "GET /api/internal/checklist-templates": () => json(200, { items: [templateSummary], example }),
    ...handlers,
  });
  render(
    <QueryClientProvider client={client()}>
      <ChecklistsSection engagementId={gID} />
    </QueryClientProvider>,
  );
  return fetchMock;
}

describe("checklists section", () => {
  it("shows progress and saves an item with its finding and If-Match", async () => {
    const fetchMock = renderSection({
      [`PUT ${base}/${cID}/items/${i1}`]: () =>
        json(200, {
          ...run,
          counts: { ...counts, open: 0, finding: 1 },
          items: [
            { ...item(i1, "Login", "finding", 2), findings: [{ id: fID, title: "No lockout", severity: "high" }] },
            item(i2, "Logout", "passed", 2),
          ],
        }),
    });
    expect(await screen.findByText(/1 of 2 done/)).toBeDefined();
    fireEvent.click(screen.getByRole("button", { name: "Open" }));
    fireEvent.click(await screen.findByRole("button", { name: "Open item Login" }));
    // Guidance is rendered Markdown.
    expect(within(screen.getByLabelText("Guidance")).getByText("five").tagName).toBe("STRONG");

    fireEvent.click(screen.getByRole("radio", { name: "Finding" }));
    fireEvent.click(await screen.findByRole("checkbox", { name: /No lockout/ }));
    fireEvent.change(screen.getByLabelText("Note (internal, plain text)"), { target: { value: "Five tries." } });
    fireEvent.click(screen.getByRole("button", { name: "Save item" }));

    await waitFor(async () => {
      expect(await bodiesOf(fetchMock, `PUT ${base}/${cID}/items/${i1}`)).toEqual([
        { status: "finding", note: "Five tries.", finding_ids: [fID] },
      ]);
    });
    const put = fetchMock.mock.calls.map((c) => c[0]).find((r) => r.method === "PUT");
    expect(put?.headers.get("If-Match")).toBe('"1"');
    // The row stays open with the saved state.
    expect(await screen.findByText(/Findings \(at most 20\)/)).toBeDefined();
    expect(screen.getByRole("button", { name: "Save item" })).toHaveProperty("disabled", true);
  });

  it("reports a version conflict", async () => {
    renderSection({ [`PUT ${base}/${cID}/items/${i1}`]: () => problem(412, "version_mismatch") });
    fireEvent.click(await screen.findByRole("button", { name: "Open" }));
    fireEvent.click(await screen.findByRole("button", { name: "Open item Login" }));
    fireEvent.click(screen.getByRole("radio", { name: "Passed" }));
    fireEvent.click(screen.getByRole("button", { name: "Save item" }));
    expect((await screen.findByRole("alert")).textContent).toContain("Someone else changed this");
  });

  it("starts a checklist from a template", async () => {
    const fetchMock = renderSection({ [`POST ${base}`]: () => json(201, run) });
    fireEvent.click(await screen.findByRole("button", { name: "Start a checklist" }));
    fireEvent.change(await screen.findByLabelText("Template"), { target: { value: tID } });
    fireEvent.click(screen.getByRole("button", { name: "Start" }));
    expect((await screen.findByRole("status")).textContent).toContain("was started");
    expect(await bodiesOf(fetchMock, `POST ${base}`)).toEqual([{ template_id: tID }]);
  });
});

describe("checklist templates page", () => {
  function renderPage(handlers: Record<string, Handler> = {}, canDelete = false) {
    const fetchMock = stubApi({
      "GET /api/internal/checklist-templates": () => json(200, { items: [templateSummary], example }),
      [`GET /api/internal/checklist-templates/${tID}`]: () => json(200, template),
      ...handlers,
    });
    render(
      <QueryClientProvider client={client()}>
        <ChecklistTemplatesPage canDelete={canDelete} />
      </QueryClientProvider>,
    );
    return fetchMock;
  }

  it("creates a template from the example", async () => {
    const fetchMock = renderPage({ "POST /api/internal/checklist-templates": () => json(201, template) });
    fireEvent.click(await screen.findByRole("button", { name: "Start from the example" }));
    expect(screen.getByLabelText("Name")).toHaveProperty("value", example.name);
    fireEvent.click(screen.getByRole("button", { name: "Create template" }));
    expect((await screen.findByRole("status")).textContent).toContain("was created");
    expect(await bodiesOf(fetchMock, "POST /api/internal/checklist-templates")).toEqual([example]);
  });

  it("imports JSON into the editor and reorders items", async () => {
    const fetchMock = renderPage({ "POST /api/internal/checklist-templates": () => json(201, template) });
    fireEvent.click(await screen.findByRole("button", { name: "New template" }));
    fireEvent.click(screen.getByRole("button", { name: "Edit as JSON" }));
    const area = screen.getByLabelText(/JSON \(copy it/);
    fireEvent.change(area, { target: { value: "not json" } });
    fireEvent.click(screen.getByRole("button", { name: "Apply JSON" }));
    expect((await screen.findByRole("alert")).textContent).toContain("not a checklist template");
    fireEvent.change(area, {
      target: { value: JSON.stringify({ name: "Imported", sections: [{ title: "S", items: [{ title: "a" }, { title: "b" }] }] }) },
    });
    fireEvent.click(screen.getByRole("button", { name: "Apply JSON" }));
    fireEvent.click(screen.getByRole("button", { name: "Move item 2 of section 1 up" }));
    fireEvent.click(screen.getByRole("button", { name: "Create template" }));
    await waitFor(async () => {
      expect(await bodiesOf(fetchMock, "POST /api/internal/checklist-templates")).toEqual([
        { name: "Imported", sections: [{ title: "S", items: [{ title: "b" }, { title: "a" }] }] },
      ]);
    });
  });

  it("shows a field error with its position", async () => {
    renderPage({
      "POST /api/internal/checklist-templates": () =>
        problem(400, "invalid_field", { field: "sections[0].items[0].guidance", reason: "unknown_evidence" }),
    });
    fireEvent.click(await screen.findByRole("button", { name: "Start from the example" }));
    fireEvent.click(screen.getByRole("button", { name: "Create template" }));
    expect((await screen.findByRole("alert")).textContent).toBe(
      "Section 1, item 1: the guidance references evidence, which a checklist cannot have.",
    );
  });

  it("deletes a template only for admins, with If-Match", async () => {
    const fetchMock = renderPage({ [`DELETE /api/internal/checklist-templates/${tID}`]: () => json(204, null) }, true);
    fireEvent.click(await screen.findByRole("button", { name: "Web" }));
    fireEvent.click(await screen.findByRole("button", { name: "Delete" }));
    fireEvent.click(screen.getByRole("button", { name: "Delete for good" }));
    expect((await screen.findByRole("status")).textContent).toContain("Existing checklists are kept");
    const del = fetchMock.mock.calls.map((c) => c[0]).find((r) => r.method === "DELETE");
    expect(del?.headers.get("If-Match")).toBe('"3"');
  });

  it("offers no deletion to pentesters", async () => {
    renderPage();
    fireEvent.click(await screen.findByRole("button", { name: "Web" }));
    await screen.findByRole("button", { name: "Edit" });
    expect(screen.queryByRole("button", { name: "Delete" })).toBeNull();
  });

  const bID = "0190a5e4-7b1c-7d2e-8f3a-123456789b01";
  const source = {
    key: "owasp-masvs-2",
    source_name: "OWASP Mobile Application Security Verification Standard (MASVS)",
    source_version: "2.1.0",
    source_url: "https://github.com/OWASP/masvs/releases/tag/v2.1.0",
    license: "CC BY-SA 4.0",
    license_url: "https://creativecommons.org/licenses/by-sa/4.0/",
  };
  const builtinSummary = { ...templateSummary, id: bID, name: "OWASP MASVS 2.1.0", item_count: 24, version: 1, builtin: source };
  const builtinTemplate = {
    ...builtinSummary,
    description: "The controls of the OWASP MASVS.",
    sections: [{ title: "MASVS-STORAGE Storage", items: [{ title: "The app securely stores sensitive data.", ref: "MASVS-STORAGE-1" }] }],
  };

  function renderWithBuiltin(handlers: Record<string, Handler> = {}) {
    return renderPage(
      {
        "GET /api/internal/checklist-templates": () => json(200, { items: [builtinSummary, templateSummary], example }),
        [`GET /api/internal/checklist-templates/${bID}`]: () => json(200, builtinTemplate),
        ...handlers,
      },
      true,
    );
  }

  it("shows a built-in template read-only with its source and license", async () => {
    renderWithBuiltin();
    expect(await screen.findByText("Built-in")).toBeDefined();
    expect(screen.getByText(/2\.1\.0 · CC BY-SA 4\.0/)).toBeDefined();
    fireEvent.click(screen.getByRole("button", { name: "OWASP MASVS 2.1.0" }));
    const attribution = await screen.findByLabelText("Source and license");
    const links = within(attribution).getAllByRole("link");
    expect(links.map((a) => a.getAttribute("href"))).toEqual([source.source_url, source.license_url]);
    expect(links.every((a) => a.getAttribute("rel") === "noopener noreferrer")).toBe(true);
    expect(attribution.textContent).toContain("without warranties");
    expect(screen.getByText(/installed with Pentmax/)).toBeDefined();
    // Neither edit nor delete, even for admins; copying is offered.
    expect(screen.queryByRole("button", { name: "Edit" })).toBeNull();
    expect(screen.queryByRole("button", { name: "Delete" })).toBeNull();
    expect(screen.getByRole("button", { name: "Copy" })).toBeDefined();
  });

  it("copies a built-in template and opens the copy", async () => {
    const copyID = "0190a5e4-7b1c-7d2e-8f3a-123456789b02";
    const copied = { ...template, id: copyID, name: "Copy of OWASP MASVS 2.1.0", builtin: undefined };
    const fetchMock = renderWithBuiltin({
      [`POST /api/internal/checklist-templates/${bID}/copy`]: () => json(201, copied),
      [`GET /api/internal/checklist-templates/${copyID}`]: () => json(200, copied),
    });
    fireEvent.click(await screen.findByRole("button", { name: "OWASP MASVS 2.1.0" }));
    fireEvent.click(await screen.findByRole("button", { name: "Copy" }));
    expect((await screen.findByRole("status")).textContent).toContain("“Copy of OWASP MASVS 2.1.0” was created");
    expect(await bodiesOf(fetchMock, `POST /api/internal/checklist-templates/${bID}/copy`)).toEqual([{}]);
    expect(await screen.findByRole("button", { name: "Edit" })).toBeDefined();
  });
});

describe("checklist helpers", () => {
  it("parses only template-shaped JSON", () => {
    expect(parseTemplateJSON('{"name":"a","sections":[]}')).toEqual({ name: "a", sections: [] });
    expect(parseTemplateJSON('{"name":"a","sections":[{"title":"s","items":[{"title":1}]}]}')).toBeNull();
    expect(parseTemplateJSON("[]")).toBeNull();
  });

  it("describes errors", () => {
    expect(checklistFieldMessage("sections[2].title", "required")).toBe("Section 3: the title is required.");
    expect(checklistFieldMessage("sections[0].items[4].title", "too_long")).toBe(
      "Section 1, item 5: the title is longer than 300 characters.",
    );
    expect(checklistFieldMessage("finding_ids", "unknown_finding")).toContain("not one of this engagement's");
    expect(checklistErrorMessage({ status: 409, code: "too_many_records", violations: [] })).toContain("20 checklists");
    expect(checklistErrorMessage({ status: 413, code: undefined, violations: [] })).toContain("1 MiB");
    expect(checklistErrorMessage({ status: 409, code: "template_builtin", violations: [] })).toContain("Copy the template");
    expect(progressText(counts)).toBe("1 of 2 done");
  });
});
