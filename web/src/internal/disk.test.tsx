import { QueryClient, QueryClientProvider } from "@tanstack/react-query";
import { render, screen, within } from "@testing-library/react";
import { describe, expect, it } from "vitest";
import { json, stubApi } from "../shared/test-api";
import { DiskSection, spaceText } from "./disk";

const GiB = 1024 ** 3;

function renderDisk(handlers: Parameters<typeof stubApi>[0]) {
  stubApi(handlers);
  render(
    <QueryClientProvider client={new QueryClient({ defaultOptions: { queries: { retry: false } } })}>
      <DiskSection />
    </QueryClientProvider>,
  );
}

const status = {
  min_free_percent: 10,
  filesystems: [
    { name: "files", path: "/data/files", total_bytes: 100 * GiB, free_bytes: 5 * GiB, low: true },
    { name: "report_templates", path: "/data/templates", total_bytes: 0, free_bytes: 0, low: false, error: "permission denied" },
  ],
  database_bytes: 50 * 1024 ** 2,
  audit_bytes: 2 * 1024 ** 2,
  stored_files: 12,
  stored_bytes: 3 * GiB,
  checked_at: "2026-11-28T09:00:00Z",
};

describe("disk", () => {
  it("describes the space of a file system", () => {
    expect(spaceText({ name: "files", path: "/x", total_bytes: 100 * GiB, free_bytes: 12 * GiB, low: false })).toBe(
      "12 GiB free of 100 GiB (12%)",
    );
    expect(spaceText({ name: "files", path: "/x", total_bytes: 0, free_bytes: 0, low: false, error: "gone" })).toContain("could not be read: gone");
  });

  it("shows the file systems, the database and the stored files", async () => {
    renderDisk({ "GET /api/internal/system/disk": () => json(200, status) });
    expect(await screen.findByText(/less than 10% free/)).toBeDefined();
    const items = within(screen.getByRole("list", { name: "File systems" })).getAllByRole("listitem");
    expect(items[0]?.textContent).toContain("Low: 5.0 GiB free of 100 GiB (5%)");
    expect(items[1]?.textContent).toContain("permission denied");
    const region = screen.getByRole("region", { name: "Disk" });
    expect(region.textContent).toContain("50 MiB, of which the audit log 2.0 MiB");
    expect(region.textContent).toContain("12 files, 3.0 GiB before encryption");
  });

  it("says when the warning is off, with no local directory (S3)", async () => {
    renderDisk({ "GET /api/internal/system/disk": () => json(200, { ...status, min_free_percent: 0, filesystems: [] }) });
    expect(await screen.findByText(/warning is off/)).toBeDefined();
    expect(screen.queryByRole("list", { name: "File systems" })).toBeNull();
  });

  it("reports a failure", async () => {
    renderDisk({ "GET /api/internal/system/disk": () => json(500, { title: "Internal Server Error", status: 500 }) });
    expect((await screen.findByRole("alert")).textContent).toContain("could not be loaded");
  });
});
