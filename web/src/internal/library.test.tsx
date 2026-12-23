import { QueryClient, QueryClientProvider } from "@tanstack/react-query";
import { fireEvent, render, screen, within } from "@testing-library/react";
import { describe, expect, it } from "vitest";
import { bodiesOf, json, problem, stubApi, type Handler } from "../shared/test-api";
import type { MarkdownNode, Template } from "./api/client";
import { copiedTranslation, LibraryPage, libraryErrorMessage, TemplatePicker } from "./library";
import { localeLabel, localeOptions } from "./locales";

const tID = "0190a5e4-7b1c-7d2e-8f3a-1234567890c1";
const userID = "0190a5e4-7b1c-7d2e-8f3a-1234567890b1";
const base = "/api/internal/library/templates";
const t = "2026-11-18T09:00:00Z";
const payload = '<img src=x onerror="alert(1)">';
const empty: MarkdownNode = { type: "document" };
const docs = { description: empty, impact: empty, recommendation: empty, references: empty };
const pete = { id: userID, display_name: "Pete" };

const template: Template = {
  id: tID,
  title: `SQL injection ${payload}`,
  source_locale: "en",
  locales: ["de", "en"],
  severity: "high",
  severity_source: "manual",
  severity_reason: "",
  version: 3,
  created_at: t,
  updated_at: t,
  created_by: pete,
  updated_by: pete,
  translations: [
    { locale: "de", title: "SQL-Injection", description: "", impact: "", recommendation: "", references: "", docs, source_changed: false, updated_by: pete, updated_at: t },
    {
      locale: "en",
      title: `SQL injection ${payload}`,
      description: payload,
      impact: "",
      recommendation: "",
      references: "",
      docs: { ...docs, description: { type: "document", children: [{ type: "paragraph", children: [{ type: "text", text: payload }] }] } },
      source_changed: false,
      updated_by: pete,
      updated_at: t,
    },
  ],
};
const summary = {
  id: tID,
  title: template.title,
  source_locale: "en",
  locales: ["de", "en"],
  severity: "high",
  severity_source: "manual",
  version: 3,
  created_at: t,
  updated_at: t,
};

function renderLibrary(handlers: Record<string, Handler> = {}, isAdmin = false) {
  const fetchMock = stubApi({
    "GET /api/internal/report-locales": () => json(200, { locales: ["en", "de", "fr"], fallback: "en" }),
    [`GET ${base}`]: () => json(200, { items: [summary] }),
    [`GET ${base}/${tID}`]: () => json(200, template),
    ...handlers,
  });
  const { container } = render(
    <QueryClientProvider client={new QueryClient({ defaultOptions: { queries: { retry: false } } })}>
      <LibraryPage isAdmin={isAdmin} />
    </QueryClientProvider>,
  );
  return { fetchMock, container };
}

const ifMatchOf = (fetchMock: ReturnType<typeof stubApi>, key: string) =>
  fetchMock.mock.calls
    .map((c) => c[0])
    .filter((r) => `${r.method} ${new URL(r.url).pathname}` === key)
    .map((r) => r.headers.get("If-Match"));

describe("picking a template", () => {
  const marked: Template = { ...template, translations: template.translations.map((tr) => ({ ...tr, source_changed: tr.locale === "de" })) };

  it("knows which translation the server copies", () => {
    expect(copiedTranslation(template, "de")?.locale).toBe("de");
    expect(copiedTranslation(template, "fr")?.locale).toBe("en");
    const german: Template = { ...template, source_locale: "de", translations: template.translations.filter((tr) => tr.locale === "de") };
    expect(copiedTranslation(german, "fr")?.locale).toBe("de");
  });

  it("warns when the text to copy is older than its original", async () => {
    stubApi({ [`GET ${base}`]: () => json(200, { items: [summary] }), [`GET ${base}/${tID}`]: () => json(200, marked) });
    const picked: string[] = [];
    render(
      <QueryClientProvider client={new QueryClient({ defaultOptions: { queries: { retry: false } } })}>
        <TemplatePicker reportLocale="de" busy={false} onPick={(id) => picked.push(id)} onCancel={() => undefined} />
      </QueryClientProvider>,
    );
    fireEvent.click(await screen.findByRole("button", { name: `Use template “${template.title}”` }));
    const warning = await screen.findByRole("alertdialog");
    expect(warning.textContent).toContain("The German (de) text would be copied, but the original changed after it was translated.");
    expect(warning.textContent).not.toContain("withdrew");
    expect(picked).toEqual([]);
    fireEvent.click(within(warning).getByRole("button", { name: "Use it anyway" }));
    expect(picked).toEqual([tID]);
  });
});

describe("finding library", () => {
  it("lists, filters and shows templates with their text as text", async () => {
    const { container } = renderLibrary();
    expect(await screen.findByRole("button", { name: template.title })).toBeDefined();
    fireEvent.change(screen.getByLabelText("Filter"), { target: { value: "xss" } });
    expect(screen.getByText("No template matches the filter.")).toBeDefined();
    fireEvent.change(screen.getByLabelText("Filter"), { target: { value: "de" } });
    fireEvent.click(screen.getByRole("button", { name: template.title }));
    const article = await screen.findByRole("article", { name: template.title });
    expect(within(article).getByLabelText("Description").textContent).toBe(payload);
    expect(container.querySelector("img")).toBeNull();
    // The source translation cannot be deleted; fr is missing.
    expect(within(article).queryByRole("button", { name: /Delete English/ })).toBeNull();
    expect(within(article).getByRole("button", { name: "French (fr)" })).toBeDefined();
    // Only admins see the delete button.
    expect(within(article).queryByRole("button", { name: "Delete template" })).toBeNull();
  });

  it("filters by CWE and changes it with the severity", async () => {
    const cwe = { id: 89, name: "SQL Injection", warnings: [] };
    const { fetchMock } = renderLibrary({
      [`GET ${base}`]: () => json(200, { items: [{ ...summary, cwe }] }),
      [`GET ${base}/${tID}`]: () => json(200, { ...template, cwe }),
      "GET /api/internal/cwe": () =>
        json(200, { version: "5.0", items: [cwe, { id: 564, name: "SQL Injection: Hibernate", warnings: [] }] }),
      [`PUT ${base}/${tID}`]: () => json(200, { ...template, version: 4, cwe }),
    });
    await screen.findByRole("button", { name: template.title });
    fireEvent.change(screen.getByLabelText("Filter"), { target: { value: "cwe-8" } });
    expect(screen.getByText("No template matches the filter.")).toBeDefined();
    fireEvent.change(screen.getByLabelText("Filter"), { target: { value: "CWE-89" } });
    fireEvent.click(screen.getByRole("button", { name: template.title }));
    const article = await screen.findByRole("article", { name: template.title });
    fireEvent.click(within(article).getByRole("button", { name: "Edit severity and CWE" }));
    const form = within(article).getByRole("form", { name: "Template severity and CWE" });
    fireEvent.change(within(form).getByLabelText("Search the CWE List"), { target: { value: "hibernate" } });
    fireEvent.click(await within(form).findByRole("button", { name: /^CWE-564 / }));
    fireEvent.click(within(form).getByRole("button", { name: "Save severity and CWE" }));
    expect((await screen.findByRole("status")).textContent).toContain("The severity and the CWE were saved.");
    expect(await bodiesOf(fetchMock, `PUT ${base}/${tID}`)).toEqual([{ severity: "high", cwe: 564 }]);
  });

  it("shows where a template from Vulnatrix comes from and clears the mark of a translation", async () => {
    const imported: Template = {
      ...template,
      cwe: { id: 693, name: "Protection Mechanism Failure", warnings: ["discouraged"] },
      translations: template.translations.map((tr) => ({ ...tr, source_changed: tr.locale === "de" })),
      vulnatrix: {
        id: "VX-MISC-03",
        version: "0.1.0",
        local_edit: true,
        note: {
          cwe: 693,
          cwe_unknown: false,
          cwe_rationale: `No better entry ${payload}`,
          cwe_related: [16],
          typical_cvss: { vector: "CVSS:4.0/AV:N", rationale: "A typical case." },
        },
        retired: { since: "0.3.0", reason: "Split up.", replaced_by: "VX-MISC-04" },
      },
    };
    let current = imported;
    const { fetchMock, container } = renderLibrary({
      [`GET ${base}`]: () => json(200, { items: [{ ...summary, vulnatrix_id: "VX-MISC-03", retired: true }] }),
      [`GET ${base}/${tID}`]: () => json(200, current),
      [`PUT ${base}/${tID}`]: () => {
        current = { ...imported, version: 4, cwe: { id: 1021, name: "Clickjacking", warnings: ["discouraged"] } };
        return json(200, current);
      },
      [`DELETE ${base}/${tID}/translations/de/source-changed`]: () => json(200, { ...template, version: 5 }),
    });
    expect(await screen.findByText("Withdrawn by Vulnatrix")).toBeDefined();
    fireEvent.change(screen.getByLabelText("Filter"), { target: { value: "vx-misc-03" } });
    fireEvent.click(screen.getByRole("button", { name: template.title }));
    const article = await screen.findByRole("article", { name: template.title });
    // The reason stands next to the warning, not a second time in the note.
    const warning = within(article).getByText(/MITRE discourages/);
    expect(warning.textContent).toContain(`Chosen on purpose by Vulnatrix: No better entry ${payload}`);
    const internal = within(article).getByRole("region", { name: "Internal note" });
    expect(internal.textContent).not.toContain("No better entry");
    for (const s of ["VX-MISC-03, version 0.1.0", "never in a report", "CWE-16", "not a rating: CVSS:4.0/AV:N", "Split up. Use VX-MISC-04", "was changed here"]) {
      expect(internal.textContent).toContain(s);
    }
    expect(container.querySelector("img")).toBeNull();

    // Another CWE warns for reasons of its own.
    fireEvent.click(within(article).getByRole("button", { name: "Edit severity and CWE" }));
    fireEvent.click(within(article).getByRole("button", { name: "Save severity and CWE" }));
    await within(article).findByText(/CWE-1021/);
    expect(within(article).getByText(/MITRE discourages/).textContent).not.toContain("on purpose");
    expect(internal.textContent).toContain("Why CWE-693: No better entry");

    fireEvent.click(within(article).getByRole("tab", { name: "German (de) · original changed" }));
    fireEvent.click(within(article).getByRole("button", { name: "It matches the original" }));
    expect((await screen.findByRole("status")).textContent).toBe("The German (de) text is marked as up to date.");
    expect(ifMatchOf(fetchMock, `DELETE ${base}/${tID}/translations/de/source-changed`)).toEqual(['"4"']);
  });

  it("offers the import from Vulnatrix to administrators only", async () => {
    renderLibrary();
    await screen.findByRole("button", { name: template.title });
    expect(screen.queryByRole("button", { name: "Import from Vulnatrix" })).toBeNull();
  });

  it("opens the import from Vulnatrix for administrators", async () => {
    renderLibrary({}, true);
    fireEvent.click(await screen.findByRole("button", { name: "Import from Vulnatrix" }));
    expect(screen.getByRole("form", { name: "Import from Vulnatrix" })).toBeDefined();
  });

  it("creates a template in a configured language", async () => {
    const { fetchMock } = renderLibrary({ [`POST ${base}`]: () => json(201, template) });
    fireEvent.click(await screen.findByRole("button", { name: "New template" }));
    const form = screen.getByRole("form", { name: "New template" });
    await within(form).findByRole("option", { name: "German (de)" });
    fireEvent.change(within(form).getByLabelText("Language"), { target: { value: "de" } });
    fireEvent.click(within(form).getByRole("radio", { name: "No CVSS score" }));
    fireEvent.change(within(form).getByLabelText("Severity"), { target: { value: "low" } });
    fireEvent.change(within(form).getByLabelText("Title"), { target: { value: "Offene Weiterleitung" } });
    fireEvent.click(within(form).getByRole("button", { name: "Add template" }));
    expect((await screen.findByRole("status")).textContent).toContain("was added");
    expect(await bodiesOf(fetchMock, `POST ${base}`)).toEqual([
      { locale: "de", severity: "low", title: "Offene Weiterleitung", description: "", impact: "", recommendation: "", references: "" },
    ]);
  });

  it("adds and deletes translations with the version read", async () => {
    const { fetchMock } = renderLibrary({
      [`PUT ${base}/${tID}/translations/fr`]: () => json(200, { ...template, version: 4 }),
      [`DELETE ${base}/${tID}/translations/de`]: () => json(200, { ...template, version: 4 }),
    });
    fireEvent.click(await screen.findByRole("button", { name: template.title }));
    fireEvent.click(await screen.findByRole("button", { name: "French (fr)" }));
    const form = screen.getByRole("form", { name: "French (fr) text" });
    fireEvent.change(within(form).getByLabelText("Title"), { target: { value: "Injection SQL" } });
    fireEvent.click(within(form).getByRole("button", { name: "Save French (fr) text" }));
    expect((await screen.findByRole("status")).textContent).toBe("The French (fr) text was saved.");
    expect(await bodiesOf(fetchMock, `PUT ${base}/${tID}/translations/fr`)).toEqual([
      { title: "Injection SQL", description: "", impact: "", recommendation: "", references: "" },
    ]);
    expect(ifMatchOf(fetchMock, `PUT ${base}/${tID}/translations/fr`)).toEqual(['"3"']);

    fireEvent.click(screen.getByRole("tab", { name: "German (de)" }));
    fireEvent.click(screen.getByRole("button", { name: "Delete German (de) text" }));
    expect((await screen.findByRole("status")).textContent).toBe("The German (de) text was deleted.");
    expect(ifMatchOf(fetchMock, `DELETE ${base}/${tID}/translations/de`)).toEqual(['"4"']);
  });

  it("lets admins delete a template", async () => {
    const { fetchMock } = renderLibrary({ [`DELETE ${base}/${tID}`]: () => json(204, null) }, true);
    fireEvent.click(await screen.findByRole("button", { name: template.title }));
    fireEvent.click(await screen.findByRole("button", { name: "Delete template" }));
    fireEvent.click(screen.getByRole("button", { name: "Delete template for good" }));
    expect((await screen.findByRole("status")).textContent).toContain("Findings copied from it are not affected");
    expect(ifMatchOf(fetchMock, `DELETE ${base}/${tID}`)).toEqual(['"3"']);
  });

  it("shows refusals", async () => {
    renderLibrary({ [`PUT ${base}/${tID}/translations/fr`]: () => problem(412, "version_mismatch") });
    fireEvent.click(await screen.findByRole("button", { name: template.title }));
    fireEvent.click(await screen.findByRole("button", { name: "French (fr)" }));
    const form = screen.getByRole("form", { name: "French (fr) text" });
    fireEvent.change(within(form).getByLabelText("Title"), { target: { value: "x" } });
    fireEvent.click(within(form).getByRole("button", { name: "Save French (fr) text" }));
    expect((await screen.findByRole("alert")).textContent).toContain("changed this template");
  });
});

describe("library texts", () => {
  it("explains errors", () => {
    const p = { status: 409, violations: [] };
    expect(libraryErrorMessage({ ...p, code: "source_translation" })).toContain("cannot be deleted");
    expect(libraryErrorMessage({ ...p, code: "evidence_referenced" })).toContain("evidence");
    expect(libraryErrorMessage({ ...p, code: "locale_not_enabled" })).toContain("no longer enabled");
    expect(libraryErrorMessage({ status: 400, code: "invalid_field", field: "locale", reason: "unknown_locale", violations: [] })).toContain(
      "not enabled",
    );
    expect(libraryErrorMessage({ status: 400, code: "invalid_field", field: "impact", reason: "unknown_evidence", violations: [] })).toContain(
      "cannot show evidence",
    );
  });

  it("names locales", () => {
    expect(localeLabel("de")).toBe("German (de)");
    expect(localeLabel("pt-BR")).toBe("Brazilian Portuguese (pt-BR)");
    expect(localeOptions(["en"], "hu").map((o) => o.value)).toEqual(["en", "hu"]);
    expect(localeOptions(["en", "de"], "de").map((o) => o.value)).toEqual(["en", "de"]);
  });
});
