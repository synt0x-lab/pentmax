import { QueryClient, QueryClientProvider } from "@tanstack/react-query";
import { fireEvent, render, screen, within } from "@testing-library/react";
import { afterEach, describe, expect, it, vi } from "vitest";
import { bodiesOf, json, problem, stubApi, type Handler } from "../shared/test-api";
import { ReportTemplatesPage, deleteBlockedText, templateDownloadUrl, templateErrorMessage } from "./reportTemplates";

const tID = "0190a5e4-7b1c-7d2e-8f3a-1234567890a1";
const dID = "0190a5e4-7b1c-7d2e-8f3a-1234567890a2";
const base = "/api/internal/report-templates";

function version(n: number, extra: Record<string, unknown> = {}) {
  return {
    id: `0190a5e4-7b1c-7d2e-8f3a-12345678900${String(n)}`,
    template_id: tID,
    name: "acme",
    number: n,
    title: "ACME report",
    description: "Our house style.",
    sha256: "c".repeat(64),
    size: 4096,
    files: 4,
    locales: ["en", "de"],
    data_schema: 1,
    warnings: [],
    builtin: false,
    uploader_name: "Ada Admin",
    created_at: "2026-11-18T09:00:00Z",
    in_use: false,
    ...extra,
  };
}

const builtin = {
  id: dID,
  name: "default",
  builtin: true,
  versions: [
    version(1, { id: "0190a5e4-7b1c-7d2e-8f3a-1234567890b1", template_id: dID, name: "default", builtin: true, uploader_name: "", delete_blocked: "builtin" }),
  ],
};

const acme = {
  id: tID,
  name: "acme",
  builtin: false,
  versions: [
    version(2, { warnings: [{ file: "i18n/de.json", message: "3 messages fall back to en" }] }),
    version(1, { in_use: true, delete_blocked: "in_use" }),
  ],
};

function renderPage(handlers: Record<string, Handler> = {}, previewAvailable = true) {
  const fetchMock = stubApi({
    [`GET ${base}`]: () => json(200, { items: [builtin, acme], max_bytes: 1024 * 1024, preview_available: previewAvailable }),
    "GET /api/internal/report-locales": () => json(200, { locales: ["en", "de"], fallback: "en" }),
    ...handlers,
  });
  render(
    <QueryClientProvider client={new QueryClient({ defaultOptions: { queries: { retry: false } } })}>
      <ReportTemplatesPage />
    </QueryClientProvider>,
  );
  return fetchMock;
}

function requestsTo(fetchMock: ReturnType<typeof stubApi>, key: string): Request[] {
  return fetchMock.mock.calls.map((c) => c[0]).filter((r) => `${r.method} ${new URL(r.url).pathname}` === key);
}

afterEach(() => {
  vi.unstubAllGlobals();
});

describe("report templates page", () => {
  it("lists templates and says why versions cannot be deleted", async () => {
    renderPage();
    const acmeCard = await screen.findByRole("region", { name: "Template acme" });
    const v1 = within(acmeCard).getByRole("listitem", { name: "acme version 1" });
    const del = within(v1).getByRole("button", { name: "Delete" });
    expect((del as HTMLButtonElement).disabled).toBe(true);
    expect(within(v1).getByText(/report was rendered with this version/)).toBeDefined();
    const v2 = within(acmeCard).getByRole("listitem", { name: "acme version 2" });
    expect(within(v2).getByText("1 warning")).toBeDefined();
    expect(within(v2).getByText(/3 messages fall back to en/)).toBeDefined();
    expect(within(v2).getByRole<HTMLButtonElement>("button", { name: "Delete acme version 2" }).disabled).toBe(false);

    const defaultCard = screen.getByRole("region", { name: "Template default" });
    expect(within(defaultCard).getByText(/ships with pentmax/)).toBeDefined();
    expect(within(defaultCard).queryByLabelText(/Upload new version/)).toBeNull();
    const link = within(defaultCard).getByRole("link", { name: "Download" });
    expect(link.getAttribute("href")).toBe(`${window.location.origin}${base}/${dID}/versions/${builtin.versions[0]?.id ?? ""}/content`);
  });

  it("uploads a new template as a raw body", async () => {
    const fetchMock = renderPage({ [`POST ${base}`]: () => json(201, version(1, { name: "beta" })) });
    await screen.findByRole("region", { name: "Template acme" });
    fireEvent.change(screen.getByLabelText("Upload new template"), { target: { files: [new File(["PK"], "beta.zip")] } });
    expect((await screen.findByText(/beta version 1 was uploaded/)).textContent).toBe("beta version 1 was uploaded.");
    const [req] = requestsTo(fetchMock, `POST ${base}`);
    expect(req?.headers.get("Content-Type")).toBe("application/octet-stream");
    expect(await req?.text()).toBe("PK");
  });

  it("uploads a new version to the template", async () => {
    const fetchMock = renderPage({ [`POST ${base}/${tID}/versions`]: () => json(201, version(3)) });
    await screen.findByRole("region", { name: "Template acme" });
    fireEvent.change(screen.getByLabelText("Upload new version of acme"), { target: { files: [new File(["PK"], "acme.zip")] } });
    expect(await screen.findByText("acme version 3 was uploaded.")).toBeDefined();
    expect(requestsTo(fetchMock, `POST ${base}/${tID}/versions`)).toHaveLength(1);
  });

  it("lists the problems of a refused package", async () => {
    renderPage({
      [`POST ${base}`]: () =>
        problem(400, "template_invalid", {
          problems: [
            { file: "main.typ", line: 7, message: '"eval" is not allowed' },
            { message: "template.json is missing" },
          ],
        }),
    });
    await screen.findByRole("region", { name: "Template acme" });
    fireEvent.change(screen.getByLabelText("Upload new template"), { target: { files: [new File(["PK"], "x.zip")] } });
    const alert = await screen.findByRole("alert");
    const items = within(within(alert).getByRole("list", { name: "Problems" })).getAllByRole("listitem");
    expect(items.map((i) => i.textContent)).toEqual(['main.typ:7: "eval" is not allowed', "template.json is missing"]);
  });

  it("refuses a package above the limit without sending it", async () => {
    const fetchMock = renderPage();
    await screen.findByRole("region", { name: "Template acme" });
    fireEvent.change(screen.getByLabelText("Upload new template"), { target: { files: [new File([new Uint8Array(1024 * 1024 + 1)], "big.zip")] } });
    expect((await screen.findByRole("alert")).textContent).toContain("upload limit of 1.0 MiB");
    expect(requestsTo(fetchMock, `POST ${base}`)).toHaveLength(0);
  });

  it("deletes an unused version after confirmation", async () => {
    const v2 = acme.versions[0];
    const path = `DELETE ${base}/${tID}/versions/${v2?.id ?? ""}`;
    const fetchMock = renderPage({ [path]: () => json(204, null) });
    fireEvent.click(await screen.findByRole("button", { name: "Delete acme version 2" }));
    fireEvent.click(within(screen.getByRole("group", { name: "Delete acme version 2?" })).getByRole("button", { name: "Yes, delete" }));
    expect(await screen.findByText("acme version 2 was deleted.")).toBeDefined();
    expect(requestsTo(fetchMock, path)).toHaveLength(1);
  });

  it("previews a version in the chosen language and shows renderer messages", async () => {
    const v2 = acme.versions[0];
    const path = `POST ${base}/${tID}/versions/${v2?.id ?? ""}/preview`;
    const fetchMock = renderPage({
      [path]: () => problem(422, "render_failed", { reason: "compile_error", diagnostics: "error: unknown variable: foo" }),
    });
    const row = await screen.findByRole("listitem", { name: "acme version 2" });
    await within(row).findByRole("option", { name: /German/ });
    fireEvent.change(within(row).getByLabelText("Preview language for acme version 2"), { target: { value: "de" } });
    fireEvent.click(within(row).getByRole("button", { name: "Preview acme version 2" }));
    const alert = await screen.findByRole("alert");
    expect(alert.textContent).toContain("does not render with the sample data");
    expect(alert.textContent).toContain("error: unknown variable: foo");
    expect(await bodiesOf(fetchMock, path)).toEqual([{ locale: "de", format: "pdf" }]);
  });

  it("previews the DOCX and explains a renderer without Pandoc", async () => {
    const v2 = acme.versions[0];
    const path = `POST ${base}/${tID}/versions/${v2?.id ?? ""}/preview`;
    const fetchMock = renderPage({ [path]: () => problem(422, "render_failed", { reason: "unsupported" }) });
    const row = await screen.findByRole("listitem", { name: "acme version 2" });
    fireEvent.click(within(row).getByRole("button", { name: "Preview DOCX of acme version 2" }));
    expect((await screen.findByRole("alert")).textContent).toContain("no Pandoc");
    expect(await bodiesOf(fetchMock, path)).toEqual([{ locale: "en", format: "docx" }]);
  });

  it("hides the preview without a renderer", async () => {
    renderPage({}, false);
    await screen.findByRole("region", { name: "Template acme" });
    expect(screen.queryByRole("button", { name: /Preview/ })).toBeNull();
  });
});

describe("report template helpers", () => {
  it("explains blocked deletion", () => {
    expect(deleteBlockedText(version(1, { delete_blocked: "in_use" }) as never)).toContain("impossible to reproduce");
    expect(deleteBlockedText(version(1, { delete_blocked: "builtin" }) as never)).toContain("ships with pentmax");
    expect(deleteBlockedText(version(1) as never)).toBeNull();
  });

  it("names the reason of refused operations", () => {
    expect(templateErrorMessage({ status: 409, code: "template_duplicate", violations: [], number: 2 })).toBe(
      "The package is identical to version 2.",
    );
    expect(templateErrorMessage({ status: 409, code: "template_version_in_use", violations: [] })).toContain("reproducible");
    expect(templateErrorMessage({ status: 422, code: "render_failed", reason: "timeout", violations: [] })).toContain("too long");
    expect(templateErrorMessage({ status: 422, code: "render_failed", reason: "docx_invalid", violations: [] })).toContain("safety check");
    expect(templateErrorMessage({ status: 503, code: "renderer_unavailable", violations: [] })).toContain("busy");
  });

  it("escapes IDs in download URLs", () => {
    expect(templateDownloadUrl(version(1, { template_id: "a/b", id: "c?d" }) as never)).toBe(
      `${window.location.origin}${base}/a%2Fb/versions/c%3Fd/content`,
    );
  });
});
