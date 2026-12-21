import { QueryClient, QueryClientProvider } from "@tanstack/react-query";
import { fireEvent, render, screen, within } from "@testing-library/react";
import { describe, expect, it } from "vitest";
import { bodiesOf, json, problem, stubApi, type Handler } from "../shared/test-api";
import type { MarkdownNode, Template } from "./api/client";
import { LibraryPage, libraryErrorMessage } from "./library";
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
    { locale: "de", title: "SQL-Injection", description: "", impact: "", recommendation: "", references: "", docs, updated_by: pete, updated_at: t },
    {
      locale: "en",
      title: `SQL injection ${payload}`,
      description: payload,
      impact: "",
      recommendation: "",
      references: "",
      docs: { ...docs, description: { type: "document", children: [{ type: "paragraph", children: [{ type: "text", text: payload }] }] } },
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

function renderLibrary(handlers: Record<string, Handler> = {}, canDelete = false) {
  const fetchMock = stubApi({
    "GET /api/internal/report-locales": () => json(200, { locales: ["en", "de", "fr"], fallback: "en" }),
    [`GET ${base}`]: () => json(200, { items: [summary] }),
    [`GET ${base}/${tID}`]: () => json(200, template),
    ...handlers,
  });
  const { container } = render(
    <QueryClientProvider client={new QueryClient({ defaultOptions: { queries: { retry: false } } })}>
      <LibraryPage canDelete={canDelete} />
    </QueryClientProvider>,
  );
  return { fetchMock, container };
}

const ifMatchOf = (fetchMock: ReturnType<typeof stubApi>, key: string) =>
  fetchMock.mock.calls
    .map((c) => c[0])
    .filter((r) => `${r.method} ${new URL(r.url).pathname}` === key)
    .map((r) => r.headers.get("If-Match"));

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
