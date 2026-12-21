import { QueryClient, QueryClientProvider } from "@tanstack/react-query";
import { render, screen } from "@testing-library/react";
import { describe, expect, it } from "vitest";
import { json, stubApi } from "../shared/test-api";
import { BackupSection, durationText } from "./backup";

function renderBackup(handlers: Parameters<typeof stubApi>[0]) {
  stubApi(handlers);
  render(
    <QueryClientProvider client={new QueryClient({ defaultOptions: { queries: { retry: false } } })}>
      <BackupSection />
    </QueryClientProvider>,
  );
}

const last = {
  id: "01a221e1-98b4-7a7b-acd6-9407e5256f05",
  snapshot_at: "2026-11-27T02:00:00Z",
  finished_at: "2026-11-27T02:03:00Z",
  schema_version: 36,
  archive_bytes: 3 * 1024 ** 2,
  archive_sha256: "ab".repeat(32),
  tables: 48,
  rows: 1234,
  files: 7,
  file_bytes: 2 * 1024 ** 2,
  missing_files: 0,
};
const path = "GET /api/internal/system/backup";

describe("backup", () => {
  it("renders durations", () => {
    expect(durationText(26 * 3600)).toBe("26 hours");
    expect(durationText(3600)).toBe("1 hour");
    expect(durationText(7 * 86400)).toBe("7 days");
    expect(durationText(5400)).toBe("90 minutes");
  });

  it("shows the last backup", async () => {
    renderBackup({ [path]: () => json(200, { max_age_seconds: 93600, overdue: false, last, checked_at: "2026-11-27T09:00:00Z" }) });
    const dl = await screen.findByLabelText("Last backup");
    expect(dl.textContent).toContain("schema version 36");
    expect(dl.textContent).toContain("48 tables, 1234 rows; 7 stored files");
    expect(dl.textContent).toContain("ab".repeat(32));
    expect(screen.queryByRole("status")).toBeNull();
    expect(screen.getByText(/older than 26 hours/)).toBeDefined();
  });

  it("warns when overdue and about missing files", async () => {
    renderBackup({
      [path]: () => json(200, { max_age_seconds: 93600, overdue: true, last: { ...last, missing_files: 2 }, checked_at: "2026-11-28T09:00:00Z" }),
    });
    expect((await screen.findByRole("status")).textContent).toContain("The last backup is older than 26 hours");
    expect(screen.getByLabelText("Last backup").textContent).toContain("2 stored files had no content");
  });

  it("warns when there has never been a backup", async () => {
    renderBackup({ [path]: () => json(200, { max_age_seconds: 93600, overdue: true, checked_at: "2026-11-28T09:00:00Z" }) });
    expect((await screen.findByRole("status")).textContent).toContain("No backup has been recorded");
  });

  it("says when the warning is off", async () => {
    renderBackup({ [path]: () => json(200, { max_age_seconds: 0, overdue: false, checked_at: "2026-11-28T09:00:00Z" }) });
    expect(await screen.findByText(/No backup has been recorded yet/)).toBeDefined();
    expect(screen.getByText(/warning is off/)).toBeDefined();
  });

  it("reports a failure", async () => {
    renderBackup({ [path]: () => json(500, { title: "Internal Server Error", status: 500 }) });
    expect((await screen.findByRole("alert")).textContent).toContain("could not be loaded");
  });
});
