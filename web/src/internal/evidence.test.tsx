import { QueryClient, QueryClientProvider } from "@tanstack/react-query";
import { act, fireEvent, render, screen, within } from "@testing-library/react";
import { describe, expect, it } from "vitest";
import { json, problem, stubApi, type Handler } from "../shared/test-api";
import type { MarkdownNode } from "./api/client";
import {
  EvidenceProvider,
  EvidenceSection,
  evidenceErrorMessage,
  evidenceReference,
  originalUrl,
  pastedName,
  previewText,
  previewUrl,
} from "./evidence";
import { EvidenceContext, MarkdownView } from "./markdown";

const gID = "0190a5e4-7b1c-7d2e-8f3a-1234567890e1";
const fID = "0190a5e4-7b1c-7d2e-8f3a-123456789f01";
const base = `/api/internal/engagements/${gID}/findings/${fID}/evidence`;

const shot = {
  id: "0190a5e4-7b1c-7d2e-8f3a-123456789e01",
  number: 1,
  caption: "Admin panel without login",
  preview: "available",
  width: 1280,
  height: 720,
  filename: "admin.png",
  content_type: "image/png",
  size: 2048,
  sha256: "b".repeat(64),
  uploaded_by: "0190a5e4-7b1c-7d2e-8f3a-123456789f02",
  uploader_name: "Pete Pentester",
  created_at: "2026-11-18T09:00:00Z",
  version: 1,
};

const request = {
  ...shot,
  id: "0190a5e4-7b1c-7d2e-8f3a-123456789e02",
  number: 2,
  caption: "",
  preview: "not_image",
  width: undefined,
  height: undefined,
  filename: "request.txt",
  content_type: "text/plain; charset=utf-8",
};

function renderSection(handlers: Record<string, Handler> = {}) {
  const fetchMock = stubApi({
    [`GET ${base}`]: () => json(200, { items: [shot, request], max_bytes: 1024 * 1024 }),
    [`GET /api/internal/engagements/${gID}/storage`]: () =>
      json(200, { used_bytes: 512 * 1024 * 1024, reserved_bytes: 0, quota_bytes: 2 * 1024 * 1024 * 1024, max_bytes: 1024 * 1024 }),
    ...handlers,
  });
  render(
    <QueryClientProvider client={new QueryClient({ defaultOptions: { queries: { retry: false } } })}>
      <EvidenceSection engagementId={gID} findingId={fID} />
    </QueryClientProvider>,
  );
  return fetchMock;
}

function requestsTo(fetchMock: ReturnType<typeof stubApi>, key: string): Request[] {
  return fetchMock.mock.calls.map((c) => c[0]).filter((r) => `${r.method} ${new URL(r.url).pathname}` === key);
}

describe("evidence section", () => {
  it("lists evidence with previews, originals and storage use", async () => {
    renderSection();
    const list = await screen.findByRole("list", { name: "Evidence" });
    const img = within(list).getByRole("img", { name: shot.caption });
    expect(img.getAttribute("src")).toBe(`${window.location.origin}${base}/${shot.id}/preview`);
    const original = within(list).getByRole("link", { name: "admin.png" });
    expect(original.getAttribute("href")).toBe(`${window.location.origin}${base}/${shot.id}/content`);
    expect(original.getAttribute("download")).toBe("admin.png");
    // No preview for a text file: no image is requested for it.
    expect(within(list).getAllByRole("img")).toHaveLength(1);
    expect(within(list).getByText("Not an image: kept as a file only.")).toBeDefined();
    expect(await screen.findByText(/512 MiB of 2\.0 GiB used \(25%\)/)).toBeDefined();
  });

  it("uploads a chosen file as a raw body", async () => {
    const fetchMock = renderSection({ [`POST ${base}`]: () => json(201, { ...shot, id: "x", number: 3, caption: "" }) });
    await screen.findByRole("list", { name: "Evidence" });
    fireEvent.change(screen.getByLabelText("Add evidence"), { target: { files: [new File(["png"], "login.png", { type: "image/png" })] } });
    expect((await screen.findByRole("status")).textContent).toBe("login.png was added as evidence 3. Reference it as ![](evidence:3).");
    const [req] = requestsTo(fetchMock, `POST ${base}`);
    expect(new URL(req?.url ?? "").searchParams.get("filename")).toBe("login.png");
    expect(req?.headers.get("Content-Type")).toBe("application/octet-stream");
  });

  it("uploads a pasted image, but leaves pastes into text fields alone", async () => {
    const fetchMock = renderSection({ [`POST ${base}`]: () => json(201, { ...shot, number: 3 }) });
    await screen.findByRole("list", { name: "Evidence" });
    const image = new File(["png"], "image.png", { type: "image/png" });
    const paste = (target: EventTarget) => {
      const e = new Event("paste", { bubbles: true, cancelable: true });
      Object.defineProperty(e, "clipboardData", { value: { items: [{ kind: "file", type: "image/png", getAsFile: () => image }] } });
      act(() => {
        target.dispatchEvent(e);
      });
      return e;
    };

    // Into a caption field: stays a paste of text.
    fireEvent.click(screen.getByRole("button", { name: "Edit the caption of evidence 1" }));
    const field = screen.getByRole("textbox", { name: "Caption of evidence 1" });
    expect(paste(field).defaultPrevented).toBe(false);
    expect(requestsTo(fetchMock, `POST ${base}`)).toHaveLength(0);

    expect(paste(document.body).defaultPrevented).toBe(true);
    await screen.findByRole("status");
    const [req] = requestsTo(fetchMock, `POST ${base}`);
    expect(new URL(req?.url ?? "").searchParams.get("filename")).toMatch(/^pasted-\d{4}-\d\d-\d\dT\d\d-\d\d-\d\d-\d{3}\.png$/);
  });

  it("explains a full quota with its numbers", async () => {
    renderSection({
      [`POST ${base}`]: () =>
        problem(409, "quota_exceeded", { used_bytes: 2 * 1024 * 1024 * 1024 - 1024, needed_bytes: 4096, quota_bytes: 2 * 1024 * 1024 * 1024 }),
    });
    await screen.findByRole("list", { name: "Evidence" });
    fireEvent.change(screen.getByLabelText("Add evidence"), { target: { files: [new File(["x"], "a.png")] } });
    const alert = await screen.findByRole("alert");
    expect(alert.textContent).toContain("storage quota of 2.0 GiB would be exceeded");
    expect(alert.textContent).toContain("the upload needs 4.0 KiB");
  });

  it("refuses to delete referenced evidence with a reason", async () => {
    const fetchMock = renderSection({ [`DELETE ${base}/${shot.id}`]: () => problem(409, "evidence_referenced") });
    fireEvent.click(await screen.findByRole("button", { name: "Delete evidence 1" }));
    fireEvent.click(within(screen.getByRole("group", { name: "Delete evidence 1?" })).getByRole("button", { name: "Yes, delete" }));
    expect((await screen.findByRole("alert")).textContent).toContain("Remove the reference");
    const [req] = requestsTo(fetchMock, `DELETE ${base}/${shot.id}`);
    expect(req?.headers.get("If-Match")).toBe('"1"');
  });

  it("saves a caption with the version and moves evidence", async () => {
    const fetchMock = renderSection({
      [`PUT ${base}/${shot.id}`]: () => json(200, { ...shot, caption: "New", version: 2 }),
      [`PUT ${base}/order`]: () => json(200, { items: [request, shot], max_bytes: 1024 * 1024 }),
    });
    fireEvent.click(await screen.findByRole("button", { name: "Edit the caption of evidence 1" }));
    fireEvent.change(screen.getByRole("textbox", { name: "Caption of evidence 1" }), { target: { value: "New" } });
    fireEvent.click(screen.getByRole("button", { name: "Save" }));
    expect((await screen.findByRole("status")).textContent).toBe("The caption of evidence 1 was saved.");
    const [put] = requestsTo(fetchMock, `PUT ${base}/${shot.id}`);
    expect(put?.headers.get("If-Match")).toBe('"1"');
    expect(await put?.json()).toEqual({ caption: "New" });

    expect(screen.getByRole("button", { name: "Move evidence 1 up" })).toHaveProperty("disabled", true);
    fireEvent.click(screen.getByRole("button", { name: "Move evidence 1 down" }));
    expect((await screen.findByText("The order was saved.")).textContent).toBeDefined();
    const [order] = requestsTo(fetchMock, `PUT ${base}/order`);
    expect(await order?.json()).toEqual({ order: [request.id, shot.id] });
  });
});

describe("evidence in Markdown", () => {
  const doc: MarkdownNode = {
    type: "document",
    children: [
      {
        type: "paragraph",
        children: [
          { type: "text", text: "See " },
          { type: "evidence", number: 1, text: "the panel" },
          { type: "evidence", number: 2, text: "" },
          { type: "evidence", number: 9, text: "gone" },
        ],
      },
    ],
  };

  it("shows a placeholder outside a finding", () => {
    render(<MarkdownView doc={doc} />);
    expect(screen.queryByRole("img")).toBeNull();
    expect(screen.getByText("[Evidence 1: the panel]")).toBeDefined();
  });

  it("resolves numbers to the finding's previews only", () => {
    const resolve = (n: number) =>
      n === 1 ? { number: 1, src: "/preview/1", caption: "Admin panel" } : n === 2 ? { number: 2, src: undefined, caption: "" } : undefined;
    render(
      <EvidenceContext value={resolve}>
        <MarkdownView doc={doc} />
      </EvidenceContext>,
    );
    const img = screen.getByRole("img", { name: "the panel" });
    expect(img.getAttribute("src")).toBe("/preview/1");
    expect(screen.getByRole("figure", { name: "Evidence 1: Admin panel" })).toBeDefined();
    expect(screen.getByText("[Evidence 2 (no preview)]")).toBeDefined();
    expect(screen.getByText("[Evidence 9: gone (missing)]")).toBeDefined();
    // Inline: nothing block-level inside the paragraph.
    expect(img.closest("p")?.querySelector("div, figure, p p")).toBeNull();
  });

  it("is provided from the finding's evidence list", async () => {
    stubApi({ [`GET ${base}`]: () => json(200, { items: [shot], max_bytes: 1 }) });
    render(
      <QueryClientProvider client={new QueryClient({ defaultOptions: { queries: { retry: false } } })}>
        <EvidenceProvider engagementId={gID} findingId={fID}>
          <MarkdownView doc={doc} />
        </EvidenceProvider>
      </QueryClientProvider>,
    );
    expect((await screen.findByRole("img", { name: "the panel" })).getAttribute("src")).toBe(previewUrl(gID, fID, shot.id));
  });
});

describe("evidence helpers", () => {
  it("writes references that survive any caption", () => {
    expect(evidenceReference({ number: 4, caption: "Login [admin]\nform" })).toBe("![Login  admin  form](evidence:4)");
    expect(evidenceReference({ number: 1, caption: "" })).toBe("![](evidence:1)");
  });

  it("names pasted images by time and type", () => {
    const at = new Date("2026-11-18T10:20:30.456Z");
    expect(pastedName("image/png", at)).toBe("pasted-2026-11-18T10-20-30-456.png");
    expect(pastedName("image/jpeg", at)).toBe("pasted-2026-11-18T10-20-30-456.jpg");
    expect(pastedName("image/bmp", at)).toBe("pasted-2026-11-18T10-20-30-456.png");
  });

  it("escapes IDs in URLs", () => {
    expect(originalUrl("a/b", "c", "d?e")).toBe(`${window.location.origin}/api/internal/engagements/a%2Fb/findings/c/evidence/d%3Fe/content`);
  });

  it("explains missing previews and refusals", () => {
    expect(previewText("too_large")).toContain("32 megapixels");
    expect(previewText("available")).toBe("");
    expect(evidenceErrorMessage({ status: 400, code: "invalid_field", field: "caption", reason: "too_long", violations: [] })).toContain("500");
    expect(evidenceErrorMessage({ status: 503, code: "image_busy", violations: [] })).toContain("busy");
    expect(evidenceErrorMessage({ status: 404, code: undefined, violations: [] })).toContain("no longer exists");
  });
});
