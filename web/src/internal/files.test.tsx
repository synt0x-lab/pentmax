import { QueryClient, QueryClientProvider } from "@tanstack/react-query";
import { fireEvent, render, screen, within } from "@testing-library/react";
import { describe, expect, it } from "vitest";
import { json, problem, stubApi, type Handler } from "../shared/test-api";
import { FilesSection, downloadUrl, fileErrorMessage, formatSize } from "./files";

const gID = "0190a5e4-7b1c-7d2e-8f3a-1234567890e1";
const fID = "0190a5e4-7b1c-7d2e-8f3a-123456789f01";
const base = `/api/internal/engagements/${gID}/files`;

const report = {
  id: fID,
  filename: "nmap scan – été.xml",
  content_type: "text/xml; charset=utf-8",
  size: 1536,
  sha256: "a".repeat(64),
  uploaded_by: "0190a5e4-7b1c-7d2e-8f3a-123456789f02",
  uploader_name: "Ada Admin",
  created_at: "2026-11-17T09:00:00Z",
};

function renderFiles(handlers: Record<string, Handler> = {}) {
  const fetchMock = stubApi({
    [`GET ${base}`]: () => json(200, { items: [report], max_bytes: 1024 * 1024 }),
    ...handlers,
  });
  render(
    <QueryClientProvider client={new QueryClient({ defaultOptions: { queries: { retry: false } } })}>
      <FilesSection engagementId={gID} />
    </QueryClientProvider>,
  );
  return fetchMock;
}

function requestsTo(fetchMock: ReturnType<typeof stubApi>, key: string): Request[] {
  return fetchMock.mock.calls.map((c) => c[0]).filter((r) => `${r.method} ${new URL(r.url).pathname}` === key);
}

function chooseFile(file: File) {
  fireEvent.change(screen.getByLabelText("Upload file"), { target: { files: [file] } });
}

describe("files section", () => {
  it("lists files with a download link that is an attachment", async () => {
    renderFiles();
    const table = await screen.findByRole("table");
    const link = within(table).getByRole("link", { name: report.filename });
    expect(link.getAttribute("href")).toBe(`${window.location.origin}${base}/${fID}/content`);
    expect(link.getAttribute("download")).toBe(report.filename);
    expect(within(table).getByText("1.5 KiB")).toBeDefined();
    expect(within(table).getByText("by Ada Admin")).toBeDefined();
    expect(screen.getByText(/Up to 1\.0 MiB per file/)).toBeDefined();
  });

  it("uploads the raw file with its name in the query", async () => {
    const fetchMock = renderFiles({ [`POST ${base}`]: () => json(201, report) });
    await screen.findByRole("table");
    chooseFile(new File(["<x/>"], "a&b c.xml", { type: "text/xml" }));
    expect((await screen.findByRole("status")).textContent).toBe("a&b c.xml was uploaded.");
    const [req] = requestsTo(fetchMock, `POST ${base}`);
    expect(req).toBeDefined();
    expect(new URL(req?.url ?? "").searchParams.get("filename")).toBe("a&b c.xml");
    expect(req?.headers.get("Content-Type")).toBe("application/octet-stream");
    expect(await req?.text()).toBe("<x/>");
  });

  it("refuses a file above the limit without sending it", async () => {
    const fetchMock = renderFiles();
    await screen.findByRole("table");
    chooseFile(new File([new Uint8Array(1024 * 1024 + 1)], "big.bin"));
    expect((await screen.findByRole("alert")).textContent).toBe("The file is larger than the upload limit of 1.0 MiB.");
    expect(requestsTo(fetchMock, `POST ${base}`)).toHaveLength(0);
  });

  it("explains a refused upload", async () => {
    renderFiles({ [`POST ${base}`]: () => problem(409, "too_many_files") });
    await screen.findByRole("table");
    chooseFile(new File(["x"], "a.txt"));
    expect((await screen.findByRole("alert")).textContent).toContain("maximum number of files");
  });

  it("deletes a file after confirmation", async () => {
    const fetchMock = renderFiles({ [`DELETE ${base}/${fID}`]: () => json(204, null) });
    fireEvent.click(await screen.findByRole("button", { name: `Delete ${report.filename}` }));
    expect(requestsTo(fetchMock, `DELETE ${base}/${fID}`)).toHaveLength(0);
    const confirm = screen.getByRole("group", { name: `Delete ${report.filename}?` });
    fireEvent.click(within(confirm).getByRole("button", { name: "Yes, delete" }));
    expect((await screen.findByRole("status")).textContent).toBe(`${report.filename} was deleted.`);
    expect(requestsTo(fetchMock, `DELETE ${base}/${fID}`)).toHaveLength(1);
  });

  it("shows an empty list", async () => {
    renderFiles({ [`GET ${base}`]: () => json(200, { items: [], max_bytes: 100 * 1024 * 1024 }) });
    expect(await screen.findByText("No files yet.")).toBeDefined();
  });
});

describe("file helpers", () => {
  it("formats sizes in binary units", () => {
    expect(formatSize(0)).toBe("0 B");
    expect(formatSize(1023)).toBe("1023 B");
    expect(formatSize(1024)).toBe("1.0 KiB");
    expect(formatSize(100 * 1024 * 1024)).toBe("100 MiB");
    expect(formatSize(3 * 1024 * 1024 * 1024)).toBe("3.0 GiB");
  });

  it("escapes IDs in download URLs", () => {
    expect(downloadUrl("a/b", "c?d")).toBe(`${window.location.origin}/api/internal/engagements/a%2Fb/files/c%3Fd/content`);
  });

  it("names the reason of refused operations", () => {
    expect(fileErrorMessage({ status: 400, code: "invalid_field", violations: [] })).toContain("file name");
    expect(fileErrorMessage({ status: 500, code: "file_unavailable", violations: [] })).toContain("damaged");
    expect(fileErrorMessage({ status: 404, code: undefined, violations: [] })).toContain("no longer exists");
    expect(fileErrorMessage({ status: 413, code: undefined, violations: [] })).toBe("The file is larger than the upload limit.");
  });
});
