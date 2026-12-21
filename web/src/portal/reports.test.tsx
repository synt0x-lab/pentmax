import { QueryClient, QueryClientProvider } from "@tanstack/react-query";
import { render, screen, within } from "@testing-library/react";
import { describe, expect, it } from "vitest";
import { json, stubApi, type Handler } from "../shared/test-api";
import { PortalReports, portalReportUrl, sizeText } from "./reports";

const gID = "0190a5e4-7b1c-7d2e-8f3a-1234567890e1";
const base = `/api/portal/engagements/${gID}/reports`;
const t = "2026-11-20T09:00:00Z";

const v2 = {
  id: "0190a5e4-7b1c-7d2e-8f3a-123456789002",
  number: 2,
  kind: "report",
  locale: "en",
  pdf_sha256: "ab".repeat(32),
  pdf_size: 2048,
  generated_at: t,
  published_at: t,
  latest: true,
  downloads: [{ name: "Carol", format: "pdf", at: t }],
};
const v1 = { ...v2, id: "0190a5e4-7b1c-7d2e-8f3a-123456789001", number: 1, latest: false, downloads: [] };

function renderReports(handlers: Record<string, Handler>) {
  stubApi(handlers);
  render(
    <QueryClientProvider client={new QueryClient({ defaultOptions: { queries: { retry: false } } })}>
      <PortalReports engagementId={gID} />
    </QueryClientProvider>,
  );
}

describe("portal reports", () => {
  it("lists the published versions with their hash, download link and downloads", async () => {
    renderReports({ [`GET ${base}`]: () => json(200, { reports: [v2, v1] }) });
    const latest = await screen.findByRole("listitem", { name: "Report version 2" });
    expect(within(latest).getByText("Latest")).toBeDefined();
    expect(within(latest).getByText(`SHA-256 ${v2.pdf_sha256}`)).toBeDefined();
    expect(within(latest).getByRole("link", { name: "Download PDF" }).getAttribute("href")).toBe(portalReportUrl(gID, v2.id));
    expect(within(latest).getByText("Downloaded once")).toBeDefined();
    const older = screen.getByRole("listitem", { name: "Report version 1" });
    expect(within(older).queryByText("Latest")).toBeNull();
    expect(within(older).queryByText(/Downloaded/)).toBeNull();
    // No DOCX was made with these versions.
    expect(within(latest).queryByRole("link", { name: "Download DOCX" })).toBeNull();
  });

  it("offers the DOCX of a version made with one and says which document was downloaded", async () => {
    const withDOCX = {
      ...v2,
      docx_sha256: "ef".repeat(32),
      docx_size: 4096,
      downloads: [
        { name: "Carol", format: "docx", at: t },
        { name: "Carol", format: "pdf", at: t },
      ],
    };
    renderReports({ [`GET ${base}`]: () => json(200, { reports: [withDOCX] }) });
    const item = await screen.findByRole("listitem", { name: "Report version 2" });
    expect(within(item).getByRole("link", { name: "Download DOCX" }).getAttribute("href")).toBe(portalReportUrl(gID, v2.id, "docx"));
    expect(portalReportUrl(gID, v2.id, "docx").endsWith(`${base}/${v2.id}/docx`)).toBe(true);
    expect(within(item).getByText(/DOCX 4\.0 KiB, SHA-256 efef/)).toBeDefined();
    expect(within(item).getByText(/the PDF is the report of record/)).toBeDefined();
    expect(within(item).getByText("Carol, DOCX", { exact: false })).toBeDefined();
    expect(within(item).getByText("Carol, PDF", { exact: false })).toBeDefined();
  });

  it("shows a retest report with its round and the original it refers to", async () => {
    const r3 = {
      ...v2,
      id: "0190a5e4-7b1c-7d2e-8f3a-123456789003",
      number: 3,
      kind: "retest",
      retest_number: 1,
      original: { number: 2, pdf_sha256: v2.pdf_sha256 },
      downloads: [],
    };
    renderReports({ [`GET ${base}`]: () => json(200, { reports: [r3, v2] }) });
    const item = await screen.findByRole("listitem", { name: "Retest report version 3" });
    expect(within(item).getByText(/retest round 1/)).toBeDefined();
    expect(within(item).getByText("Latest")).toBeDefined();
    expect(within(item).getByText(/The results refer to report version 2/)).toBeDefined();
    // Both carry "Latest": the newest of each kind.
    expect(within(screen.getByRole("listitem", { name: "Report version 2" })).getByText("Latest")).toBeDefined();
  });

  it("says when nothing is published", async () => {
    renderReports({ [`GET ${base}`]: () => json(200, { reports: [] }) });
    expect(await screen.findByText("No report has been published yet.")).toBeDefined();
  });

  it("formats sizes", () => {
    expect(sizeText(512)).toBe("512 bytes");
    expect(sizeText(2048)).toBe("2.0 KiB");
    expect(sizeText(3 * 1024 * 1024)).toBe("3.0 MiB");
  });
});
