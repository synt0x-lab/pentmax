import { fireEvent, render, screen } from "@testing-library/react";
import { describe, expect, it } from "vitest";
import { json, stubApi } from "../shared/test-api";
import { RendererStatusSection, rendererStatusText } from "./renderer";

const t = "2026-11-18T09:00:00Z";

describe("renderer status", () => {
  it("checks the renderer on request", async () => {
    const fetchMock = stubApi({
      "GET /api/internal/system/renderer": () =>
        json(200, {
          configured: true,
          ok: true,
          duration_ms: 412,
          pdf_bytes: 9000,
          pdf_sha256: "ab".repeat(32),
          renderer_version: "1.2.0",
          typst_version: "typst 0.15.1 (9dfd3a08)",
          pandoc_version: "pandoc 3.14",
          checked_at: t,
        }),
    });
    render(<RendererStatusSection />);
    // Nothing is checked before the click.
    expect(fetchMock).not.toHaveBeenCalled();
    fireEvent.click(screen.getByRole("button", { name: "Check the renderer" }));
    const status = await screen.findByRole("status");
    expect(status.textContent).toContain("rendered in 412 ms");
    expect(status.textContent).toContain("typst 0.15.1");
    expect(status.textContent).toContain("pandoc 3.14");
  });

  it("says when the renderer cannot make DOCX files", async () => {
    stubApi({
      "GET /api/internal/system/renderer": () =>
        json(200, { configured: true, ok: true, renderer_version: "1.2.0", typst_version: "typst 0.15.1", pandoc_version: "", checked_at: t }),
    });
    render(<RendererStatusSection />);
    fireEvent.click(screen.getByRole("button", { name: "Check the renderer" }));
    expect((await screen.findByRole("status")).textContent).toContain("no Pandoc");
  });

  it("explains failures", async () => {
    stubApi({ "GET /api/internal/system/renderer": () => json(200, { configured: true, ok: false, code: "unauthorized", checked_at: t }) });
    render(<RendererStatusSection />);
    fireEvent.click(screen.getByRole("button", { name: "Check the renderer" }));
    expect((await screen.findByRole("status")).textContent).toContain("refused the token");
  });

  it("names every code", () => {
    const base = { configured: true, ok: false, checked_at: t };
    expect(rendererStatusText({ ...base, configured: false, code: "not_configured" })).toContain("No renderer is configured");
    expect(rendererStatusText({ ...base, code: "unavailable" })).toContain("cannot be reached");
    expect(rendererStatusText({ ...base, code: "compile_error" })).toContain("compile_error");
  });
});
