import { fireEvent, render, screen } from "@testing-library/react";
import { afterEach, describe, expect, it, vi } from "vitest";
import { json, stubApi } from "../shared/test-api";
import { anchorFileName, AuditAnchorSection } from "./auditAnchor";

const anchor = {
  format: "pentmax-audit-anchor/1",
  instance_id: "0190f1a2-b3c4-7d5e-8f70-8192a3b4c5d1",
  seq: 42,
  hash: "ab".repeat(32),
  recorded_at: "2026-11-28T09:00:00Z",
} as const;

afterEach(() => {
  vi.restoreAllMocks();
});

describe("audit anchor", () => {
  it("names the file after the position and the day", () => {
    expect(anchorFileName(anchor)).toBe("pentmax-audit-anchor-42-20261128.json");
  });

  it("downloads the anchor file", async () => {
    stubApi({ "GET /api/internal/system/audit-anchor": () => json(200, anchor) });
    const create = vi.fn(() => "blob:anchor");
    URL.createObjectURL = create;
    URL.revokeObjectURL = vi.fn();
    const click = vi.spyOn(HTMLAnchorElement.prototype, "click").mockImplementation(() => undefined);
    render(<AuditAnchorSection />);
    fireEvent.click(screen.getByRole("button", { name: "Download anchor" }));
    expect((await screen.findByRole("status")).textContent).toContain("event 42");
    expect(click).toHaveBeenCalledOnce();
    expect(create).toHaveBeenCalledOnce();
  });

  it("says there is nothing to anchor before the first event", async () => {
    stubApi({ "GET /api/internal/system/audit-anchor": () => json(200, { ...anchor, seq: 0, hash: "0".repeat(64) }) });
    render(<AuditAnchorSection />);
    fireEvent.click(screen.getByRole("button", { name: "Download anchor" }));
    expect((await screen.findByRole("alert")).textContent).toContain("no events yet");
  });

  it("reports a failure", async () => {
    stubApi({ "GET /api/internal/system/audit-anchor": () => json(500, { title: "Internal Server Error", status: 500 }) });
    render(<AuditAnchorSection />);
    fireEvent.click(screen.getByRole("button", { name: "Download anchor" }));
    expect((await screen.findByRole("alert")).textContent).toContain("could not be read");
  });
});
