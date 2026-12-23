import { QueryClient, QueryClientProvider } from "@tanstack/react-query";
import { fireEvent, render, screen, within } from "@testing-library/react";
import { describe, expect, it } from "vitest";
import { bodiesOf, json, problem, stubApi, type Handler } from "../shared/test-api";
import { deliveryErrorMessage } from "./delivery";
import { deliveryBlocks, failureText, originalChoices, reportDownloadUrl, reportErrorMessage, ReportsSection, reportWarningText, type Version } from "./reports";

const gID = "0190a5e4-7b1c-7d2e-8f3a-1234567890e1";
const peteID = "0190a5e4-7b1c-7d2e-8f3a-1234567890b1";
const adaID = "0190a5e4-7b1c-7d2e-8f3a-1234567890b2";
const tvID = "0190a5e4-7b1c-7d2e-8f3a-1234567890f1";
const base = `/api/internal/engagements/${gID}`;
const t = "2026-11-19T09:00:00Z";

const version = {
  id: "0190a5e4-7b1c-7d2e-8f3a-123456789001",
  number: 1,
  kind: "report",
  template: { version_id: tvID, name: "default", number: 1 },
  locale: "en",
  include_authorizations: false,
  final_findings_only: false,
  docx: false,
  generated_at: t,
  requested_by: { id: adaID, display_name: "Ada" },
  status: "ready",
  pdf_sha256: "ab".repeat(32),
  pdf_size: 2048,
  data_sha256: "cd".repeat(32),
  findings: 2,
  warnings: ["report.findings_not_final"],
  approved: false,
  version: 2,
  created_at: t,
};

const emptySummary = { summary: "", doc: { type: "document", children: [] }, version: 0 };

const templates = {
  items: [
    {
      id: "0190a5e4-7b1c-7d2e-8f3a-1234567890f0",
      name: "default",
      builtin: true,
      versions: [
        {
          id: tvID,
          template_id: "0190a5e4-7b1c-7d2e-8f3a-1234567890f0",
          name: "default",
          number: 1,
          title: "Default",
          description: "",
          sha256: "",
          size: 1,
          files: 1,
          locales: ["en"],
          data_schema: 1,
          kind: "report",
          warnings: [],
          builtin: true,
          uploader_name: "",
          created_at: t,
          in_use: true,
        },
      ],
    },
  ],
  max_bytes: 1,
  preview_available: true,
};

function renderReports(handlers: Record<string, Handler> = {}, userId = peteID, state = "reporting") {
  const fetchMock = stubApi({
    "GET /api/internal/session": () =>
      json(200, { user: { id: userId, email: "p@example.test", display_name: "Pete", role: "pentester" }, state: "full" }),
    [`GET ${base}/report-summary`]: () => json(200, emptySummary),
    [`GET ${base}/reports`]: () => json(200, { items: [version], renderer_available: true, review_required: false }),
    "GET /api/internal/report-templates": () => json(200, templates),
    ...handlers,
  });
  render(
    <QueryClientProvider client={new QueryClient({ defaultOptions: { queries: { retry: false } } })}>
      <ReportsSection engagementId={gID} reportLocale="de" engagementState={state} />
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

describe("reports section", () => {
  it("lists the versions with their status, download and hashes", async () => {
    renderReports({
      [`GET ${base}/reports`]: () =>
        json(200, {
          items: [
            {
              ...version,
              id: "0190a5e4-7b1c-7d2e-8f3a-123456789003",
              number: 3,
              status: "failed",
              error_code: "compile_error",
              diagnostics: "error: <b>unknown variable</b>",
              findings: undefined,
              warnings: [],
              pdf_sha256: undefined,
              pdf_size: undefined,
              data_sha256: undefined,
            },
            { ...version, id: "0190a5e4-7b1c-7d2e-8f3a-123456789002", number: 2, status: "pending", job_state: "running", findings: undefined, warnings: [] },
            {
              ...version,
              docx: true,
              docx_sha256: "ef".repeat(32),
              docx_size: 4096,
              finalized: { at: t, by: { id: peteID, display_name: "Pete" } },
            },
          ],
          renderer_available: true,
          review_required: false,
        }),
    });
    const list = await screen.findByRole("list", { name: "Report versions" });
    const v1 = within(list).getByRole("listitem", { name: "Report version 1" });
    expect(within(v1).getByText("Final")).toBeDefined();
    expect(within(v1).getByRole("link", { name: "Download PDF" }).getAttribute("href")).toBe(reportDownloadUrl(gID, version.id));
    expect(within(v1).getByText(/SHA-256 abab/)).toBeDefined();
    // The DOCX made with it.
    const docxLink = within(v1).getByRole("link", { name: "Download DOCX" }).getAttribute("href");
    expect(docxLink).toBe(reportDownloadUrl(gID, version.id, "docx"));
    expect(docxLink?.endsWith(`/api/internal/engagements/${gID}/reports/${version.id}/docx`)).toBe(true);
    expect(within(v1).getByText(/DOCX 4\.0 KiB, SHA-256 efef/)).toBeDefined();
    expect(within(v1).getByText(/with DOCX/)).toBeDefined();
    expect(v1.textContent).toContain("· 2 findings");
    // A final version is neither finalized again nor deleted.
    expect(within(v1).queryByRole("button", { name: "Finalize" })).toBeNull();
    expect(within(v1).queryByRole("button", { name: /Delete/ })).toBeNull();

    const v2 = within(list).getByRole("listitem", { name: "Report version 2" });
    expect(within(v2).getByText("Rendering…")).toBeDefined();
    // The render job counts the findings: no count while it renders.
    expect(v2.textContent).not.toMatch(/\d+ findings?/);
    expect(within(v2).queryByRole("link", { name: "Download PDF" })).toBeNull();
    expect(within(v2).queryByRole("link", { name: "Download DOCX" })).toBeNull();

    const v3 = within(list).getByRole("listitem", { name: "Report version 3" });
    expect(within(v3).getByText(failureText("compile_error"))).toBeDefined();
    // Typst's messages are text.
    expect(within(v3).getByText("error: <b>unknown variable</b>")).toBeDefined();
    expect(v3.querySelector("b")).toBeNull();
  });

  it("asks for a version with the chosen template and options", async () => {
    const fetchMock = renderReports({
      [`POST ${base}/reports`]: () => json(202, { ...version, id: "0190a5e4-7b1c-7d2e-8f3a-123456789004", number: 4, status: "pending", findings: undefined, warnings: [] }),
    });
    const form = await screen.findByRole("form", { name: "New report version" });
    // The template has no German texts.
    expect(within(form).getByText(/has no texts in/)).toBeDefined();
    // A version for the client leaves drafts out unless asked to include them.
    const finalOnly = within(form).getByRole("checkbox", { name: /Only final findings/ });
    expect(finalOnly).toHaveProperty("checked", true);
    fireEvent.click(finalOnly);
    fireEvent.click(within(form).getByRole("button", { name: "Make report version" }));
    expect((await screen.findByRole("status")).textContent).toBe("Version 4 is being rendered.");
    expect(await bodiesOf(fetchMock, `POST ${base}/reports`)).toEqual([
      { template_version_id: tvID, include_authorizations: false, final_findings_only: false, include_cwe: false, docx: false },
    ]);
  });

  it("asks for a version with a DOCX", async () => {
    const fetchMock = renderReports({
      [`POST ${base}/reports`]: () => json(202, { ...version, id: "0190a5e4-7b1c-7d2e-8f3a-123456789004", number: 4, status: "pending", docx: true, findings: undefined, warnings: [] }),
    });
    const form = await screen.findByRole("form", { name: "New report version" });
    fireEvent.click(within(form).getByRole("checkbox", { name: /Also make a DOCX/ }));
    // The CWE is an option of its own, off by default.
    const cwe = within(form).getByRole("checkbox", { name: /Show the CWE/ });
    expect(cwe).toHaveProperty("checked", false);
    fireEvent.click(cwe);
    fireEvent.click(within(form).getByRole("button", { name: "Make report version" }));
    expect((await screen.findByRole("status")).textContent).toBe("Version 4 is being rendered.");
    expect(await bodiesOf(fetchMock, `POST ${base}/reports`)).toEqual([
      { template_version_id: tvID, include_authorizations: false, final_findings_only: true, include_cwe: true, docx: true },
    ]);
  });

  it("acknowledges the warnings of a finalization with a reason", async () => {
    let calls = 0;
    const fetchMock = renderReports({
      [`POST ${base}/reports/${version.id}/finalize`]: () => {
        calls++;
        return calls === 1
          ? json(409, { status: 409, code: "preconditions_unmet", warnings: ["report.findings_not_final"] })
          : json(200, { ...version, version: 3, finalized: { at: t, by: { id: peteID, display_name: "Pete" } } });
      },
    });
    const item = await screen.findByRole("listitem", { name: "Report version 1" });
    expect(within(item).getByText(reportWarningText("report.findings_not_final"))).toBeDefined();
    fireEvent.click(within(item).getByRole("button", { name: "Finalize" }));
    const form = await screen.findByRole("form", { name: "Warnings for version 1" });
    fireEvent.click(within(form).getByRole("checkbox", { name: /report\.findings_not_final/ }));
    fireEvent.change(within(form).getByLabelText(/Reason/), { target: { value: "Drafts are informational" } });
    fireEvent.click(within(form).getByRole("button", { name: "Continue despite the warnings" }));
    expect((await screen.findByRole("status")).textContent).toBe("Version 1 is final.");
    expect(await bodiesOf(fetchMock, `POST ${base}/reports/${version.id}/finalize`)).toEqual([
      {},
      { acknowledge: ["report.findings_not_final"], reason: "Drafts are informational" },
    ]);
    expect(ifMatchOf(fetchMock, `POST ${base}/reports/${version.id}/finalize`)).toEqual(['"2"', '"2"']);
  });

  it("leaves the approval of an own version to someone else under review", async () => {
    renderReports(
      { [`GET ${base}/reports`]: () => json(200, { items: [version], renderer_available: true, review_required: true }) },
      adaID,
    );
    const item = await screen.findByRole("listitem", { name: "Report version 1" });
    expect(await within(item).findByText(/another member of the team approves it/)).toBeDefined();
    expect(within(item).queryByRole("button", { name: "Approve and finalize" })).toBeNull();
  });

  it("deletes a version that is not final after a confirmation", async () => {
    const fetchMock = renderReports({ [`DELETE ${base}/reports/${version.id}`]: () => json(204, null) });
    const item = await screen.findByRole("listitem", { name: "Report version 1" });
    fireEvent.click(within(item).getByRole("button", { name: "Delete version 1" }));
    fireEvent.click(within(item).getByRole("button", { name: "Yes, delete" }));
    expect((await screen.findByRole("status")).textContent).toBe("Version 1 was deleted.");
    expect(fetchMock.mock.calls.some((c) => c[0].method === "DELETE")).toBe(true);
  });

  it("saves the summary with the version it read", async () => {
    const fetchMock = renderReports({
      [`PUT ${base}/report-summary`]: () =>
        json(200, { summary: "**Two** issues", doc: { type: "document", children: [] }, version: 1 }),
    });
    fireEvent.click(await screen.findByRole("button", { name: "Write summary" }));
    fireEvent.change(screen.getByRole("textbox", { name: "Summary" }), { target: { value: "**Two** issues" } });
    fireEvent.click(screen.getByRole("button", { name: "Save summary" }));
    expect((await screen.findByRole("status")).textContent).toBe("The summary was saved.");
    expect(await bodiesOf(fetchMock, `PUT ${base}/report-summary`)).toEqual([{ summary: "**Two** issues" }]);
    expect(ifMatchOf(fetchMock, `PUT ${base}/report-summary`)).toEqual(['"0"']);
  });

  it("offers no new version without a renderer", async () => {
    renderReports({ [`GET ${base}/reports`]: () => json(200, { items: [], renderer_available: false, review_required: false }) });
    expect(await screen.findByText(/No renderer is configured/)).toBeDefined();
    expect(screen.queryByRole("form", { name: "New report version" })).toBeNull();
    expect(screen.getByText("No report versions yet.")).toBeDefined();
  });

  it("explains a refused request", async () => {
    renderReports({ [`POST ${base}/reports`]: () => problem(409, "reports_busy") });
    const form = await screen.findByRole("form", { name: "New report version" });
    fireEvent.click(within(form).getByRole("button", { name: "Make report version" }));
    expect((await screen.findByRole("alert")).textContent).toContain("are rendering");
  });
});

describe("report texts", () => {
  it("publishes a final version after a confirmation and lists its downloads", async () => {
    const final = { ...version, finalized: { by: { id: adaID, display_name: "Ada" }, at: t } };
    const fetchMock = renderReports({
      [`GET ${base}/reports`]: () => json(200, { items: [final], renderer_available: true, review_required: false }),
      [`POST ${base}/reports/${version.id}/publish`]: () => json(200, { ...final, published: { by: { id: peteID, display_name: "Pete" }, at: t } }),
      [`GET ${base}/reports/${version.id}/downloads`]: () =>
        json(200, {
          downloads: [
            { id: tvID, user: { id: peteID, display_name: "Carol Client" }, surface: "portal", format: "pdf", sha256: "ab".repeat(32), at: t },
            { id: adaID, user: { id: peteID, display_name: "Carol Client" }, surface: "portal", format: "docx", sha256: "ef".repeat(32), at: t },
          ],
        }),
    });
    const item = await screen.findByRole("listitem", { name: "Report version 1" });
    expect(within(item).getByText("Not published to the client's portal.")).toBeDefined();
    fireEvent.click(within(item).getByRole("button", { name: "Publish to the client" }));
    fireEvent.click(within(within(item).getByRole("group", { name: "Publish version 1?" })).getByRole("button", { name: "Yes, publish" }));
    expect((await screen.findByRole("status")).textContent).toBe("Version 1 is published to the client's portal.");
    expect(fetchMock.mock.calls.some((c) => c[0].method === "POST" && c[0].url.endsWith("/publish"))).toBe(true);

    fireEvent.click(within(item).getByRole("button", { name: "Show downloads" }));
    const downloads = await within(item).findByRole("list", { name: "Downloads of version 1" });
    expect(downloads.textContent).toContain("Carol Client · client portal · PDF");
    expect(downloads.textContent).toContain("Carol Client · client portal · DOCX");
  });

  it("offers no publication before reporting", async () => {
    const final = { ...version, finalized: { by: { id: adaID, display_name: "Ada" }, at: t } };
    renderReports({ [`GET ${base}/reports`]: () => json(200, { items: [final], renderer_available: true, review_required: false }) }, peteID, "testing");
    const item = await screen.findByRole("listitem", { name: "Report version 1" });
    expect(within(item).queryByRole("button", { name: "Publish to the client" })).toBeNull();
  });

  it("withdraws a published version with a reason", async () => {
    const published = {
      ...version,
      finalized: { by: { id: adaID, display_name: "Ada" }, at: t },
      published: { by: { id: adaID, display_name: "Ada" }, at: t },
    };
    const fetchMock = renderReports({
      [`GET ${base}/reports`]: () => json(200, { items: [published], renderer_available: true, review_required: false }),
      [`POST ${base}/reports/${version.id}/withdraw`]: () => json(200, { ...published, published: undefined }),
    });
    const item = await screen.findByRole("listitem", { name: "Report version 1" });
    expect(within(item).getByText(/Published to the client's portal by Ada/)).toBeDefined();
    fireEvent.click(within(item).getByRole("button", { name: "Withdraw from the client" }));
    const form = within(item).getByRole("form", { name: "Withdraw version 1" });
    fireEvent.change(within(form).getByLabelText(/Reason/), { target: { value: "Wrong recipient." } });
    fireEvent.click(within(form).getByRole("button", { name: "Withdraw" }));
    expect((await screen.findByRole("status")).textContent).toBe("Version 1 was withdrawn from the client's portal.");
    expect(await bodiesOf(fetchMock, `POST ${base}/reports/${version.id}/withdraw`)).toEqual([{ reason: "Wrong recipient." }]);
  });
  it("explains errors and failures", () => {
    expect(reportErrorMessage({ status: 409, code: "approver_is_requester", violations: [] })).toContain("Another member");
    expect(reportErrorMessage({ status: 400, code: "invalid_field", violations: [], field: "reason", reason: "required" })).toContain(
      "Give a reason",
    );
    expect(reportErrorMessage({ status: 404, code: undefined, violations: [] })).toContain("no longer exists");
    expect(failureText("render.busy")).toContain("busy");
    expect(failureText("abandoned")).toContain("stopped");
    expect(failureText("something_new")).toContain("something_new");
    expect(failureText("unsupported")).toContain("no Pandoc");
    expect(failureText("docx_invalid")).toContain("safety check");
    expect(reportWarningText("x.y")).toBe("x.y");
    expect(reportWarningText("report.assets_out_of_scope")).toContain("scope");
    expect(reportWarningText("report.cvss_stale")).toContain("stored CVSS score");
    expect(reportWarningText("report.original_superseded")).toContain("newer final report version");
    expect(deliveryErrorMessage({ status: 409, code: "original_not_published", violations: [] })).toContain("Publish it first");
    expect(deliveryErrorMessage({ status: 409, code: "retest_reports_published", violations: [] })).toContain("Withdraw them first");
    expect(
      reportErrorMessage({
        status: 400,
        code: "invalid_field",
        violations: [],
        field: "original_report_version_id",
        reason: "findings_not_in_original",
      }),
    ).toContain("every finding of the round");
    expect(
      reportErrorMessage({ status: 400, code: "invalid_field", violations: [], field: "template_version_id", reason: "template_kind_mismatch" }),
    ).toContain("other kind");
  });

  it("blocks publishing a retest report without its original and withdrawing a referenced original", () => {
    const stamp = { by: { id: adaID, display_name: "Ada" }, at: t };
    const base1 = version as unknown as Version;
    const original: Version = { ...base1, finalized: stamp };
    const retest: Version = {
      ...base1,
      id: "r",
      number: 2,
      kind: "retest",
      finalized: stamp,
      original: { id: original.id, number: 1, pdf_sha256: "ab".repeat(32) },
    };
    expect(deliveryBlocks(retest, [original, retest]).publishBlocked).toContain("Publish report version 1 first");
    const publishedOriginal: Version = { ...original, published: stamp };
    expect(deliveryBlocks(retest, [publishedOriginal, retest]).publishBlocked).toBeUndefined();
    expect(deliveryBlocks(publishedOriginal, [publishedOriginal, retest]).withdrawBlocked).toBeUndefined();
    const publishedRetest: Version = { ...retest, published: stamp };
    expect(deliveryBlocks(publishedOriginal, [publishedOriginal, publishedRetest]).withdrawBlocked).toContain("version 2");
    expect(deliveryBlocks(original, [original]).publishBlocked).toBeUndefined();
  });
  it("prefers the newest published final report as the original", () => {
    const v = (number: number, extra: Partial<Version>): Version => ({ ...(version as unknown as Version), number, id: String(number), ...extra });
    const stamp = { by: { id: adaID, display_name: "Ada" }, at: t };
    const items = [
      v(1, { finalized: stamp, published: stamp }),
      v(2, { finalized: stamp }),
      v(3, {}),
      v(4, { kind: "retest", finalized: stamp, published: stamp }),
    ];
    const o = originalChoices(items);
    expect(o.choices.map((x) => x.number)).toEqual([2, 1]);
    expect(o.preferred?.number).toBe(1);
    expect(originalChoices(items.slice(1)).preferred?.number).toBe(2);
    expect(originalChoices([]).preferred).toBeUndefined();
  });

  it("asks for a retest report of a completed round against the chosen original", async () => {
    const stamp = { by: { id: adaID, display_name: "Ada" }, at: t };
    const v1 = { ...version, finalized: stamp, published: stamp, warnings: [] };
    const v2 = { ...version, id: "0190a5e4-7b1c-7d2e-8f3a-123456789002", number: 2, finalized: stamp, warnings: [] };
    const retestTV = "0190a5e4-7b1c-7d2e-8f3a-1234567890f9";
    const retestReport = {
      ...version,
      id: "0190a5e4-7b1c-7d2e-8f3a-123456789005",
      number: 5,
      kind: "retest",
      template: { version_id: retestTV, name: "retest", number: 1 },
      retest: { id: "0190a5e4-7b1c-7d2e-8f3a-1234567890c2", number: 2 },
      original: { id: version.id, number: 1, pdf_sha256: "ef".repeat(32) },
      warnings: [],
    };
    const tv = templates.items[0]?.versions[0];
    const fetchMock = renderReports({
      [`GET ${base}/reports`]: () => json(200, { items: [retestReport, v2, v1], renderer_available: true, review_required: false }),
      "GET /api/internal/report-templates": () =>
        json(200, {
          ...templates,
          items: [
            ...templates.items,
            {
              id: "0190a5e4-7b1c-7d2e-8f3a-1234567890f8",
              name: "retest",
              builtin: true,
              versions: [{ ...tv, id: retestTV, template_id: "0190a5e4-7b1c-7d2e-8f3a-1234567890f8", name: "retest", kind: "retest" }],
            },
          ],
        }),
      [`GET ${base}/retests`]: () =>
        json(200, {
          items: [
            { id: "0190a5e4-7b1c-7d2e-8f3a-1234567890c1", number: 1, state: "completed" },
            { id: "0190a5e4-7b1c-7d2e-8f3a-1234567890c2", number: 2, state: "completed" },
            { id: "0190a5e4-7b1c-7d2e-8f3a-1234567890c3", number: 3, state: "in_progress" },
          ],
          published_findings: [],
        }),
      [`POST ${base}/reports`]: () => json(202, { ...retestReport, id: "0190a5e4-7b1c-7d2e-8f3a-123456789006", number: 6, status: "pending", findings: undefined, warnings: [] }),
    });
    // The retest report in the list names its round and the original's hash.
    const item = await screen.findByRole("listitem", { name: "Report version 5" });
    expect(within(item).getByText("Retest report")).toBeDefined();
    expect(within(item).getByText(/round 2/)).toBeDefined();
    expect(within(item).getByText(/Refers to report version 1/)).toBeDefined();
    expect(within(item).getByText("ef".repeat(32))).toBeDefined();

    const form = await screen.findByRole("form", { name: "New report version" });
    fireEvent.click(within(form).getByRole("radio", { name: "Retest report" }));
    // Only retest templates, only completed rounds (newest first), only final reports.
    const template = within(form).getByRole("combobox", { name: "Template" });
    expect(within(template).getAllByRole("option").map((o) => o.textContent)).toEqual(["retest – version 1 (built-in)"]);
    const round = await within(form).findByRole("combobox", { name: "Retest round" });
    expect(within(round).getAllByRole("option").map((o) => o.textContent)).toEqual(["Round 2", "Round 1"]);
    const original = within(form).getByRole<HTMLSelectElement>("combobox", { name: "Original report version" });
    expect(within(original).getAllByRole("option").map((o) => o.textContent)).toEqual(["Version 2", "Version 1 (published)"]);
    expect(original.value).toBe(version.id);
    // No report options for a retest report; a DOCX can be had.
    expect(within(form).getAllByRole("checkbox").map((c) => c.closest("label")?.textContent)).toEqual([
      expect.stringContaining("Also make a DOCX"),
    ]);
    fireEvent.click(within(form).getByRole("checkbox", { name: /Also make a DOCX/ }));
    fireEvent.change(round, { target: { value: "0190a5e4-7b1c-7d2e-8f3a-1234567890c1" } });
    fireEvent.click(within(form).getByRole("button", { name: "Make retest report version" }));
    expect((await screen.findByRole("status")).textContent).toBe("Version 6 is being rendered.");
    expect(await bodiesOf(fetchMock, `POST ${base}/reports`)).toEqual([
      {
        template_version_id: retestTV,
        include_authorizations: false,
        final_findings_only: false,
        include_cwe: false,
        docx: true,
        retest: { retest_id: "0190a5e4-7b1c-7d2e-8f3a-1234567890c1", original_report_version_id: version.id },
      },
    ]);
  });
});
