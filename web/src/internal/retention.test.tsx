import { QueryClient, QueryClientProvider } from "@tanstack/react-query";
import { render, screen, within } from "@testing-library/react";
import { describe, expect, it } from "vitest";
import { json, stubApi } from "../shared/test-api";
import { blobText, deletedText, purgedByText, RetentionSection } from "./retention";

const t = "2026-11-18T09:00:00Z";
const ids = ["0190f1a2-b3c4-7d5e-8f70-8192a3b4c5d1", "0190f1a2-b3c4-7d5e-8f70-8192a3b4c5d2", "0190f1a2-b3c4-7d5e-8f70-8192a3b4c5d3"];

function renderRetention(handlers: Parameters<typeof stubApi>[0]) {
  const fetchMock = stubApi(handlers);
  render(
    <QueryClientProvider client={new QueryClient({ defaultOptions: { queries: { retry: false } } })}>
      <RetentionSection />
    </QueryClientProvider>,
  );
  return fetchMock;
}

describe("retention", () => {
  it("shows the setting, what is due and the recent purges", async () => {
    renderRetention({
      "GET /api/internal/system/retention": () =>
        json(200, {
          evidence_days: 180,
          dry_run: false,
          candidates: [
            { id: ids[0], name: "Old web", client_name: "ACME", owner_name: "Pete", state: "closed", changed_at: t, due_at: t, due: true },
            { id: ids[1], name: "New web", client_name: "ACME", owner_name: "Pete", state: "cancelled", changed_at: t, due_at: t, due: false },
          ],
          purged: [
            {
              id: ids[2],
              name: "Gone",
              client_name: "Initech",
              purged_at: t,
              mode: "retention",
              report: { retention_days: 180, deleted: { findings: 1, files: 2 }, files: 2, blobs: { removed: 1, failed: 1 } },
            },
          ],
        }),
    });
    expect(await screen.findByText(/purged automatically 180 days after/)).toBeDefined();
    const due = screen.getByRole("list", { name: "Engagements due for purge" });
    const items = within(due).getAllByRole("listitem");
    expect(items[0]?.textContent).toContain("due now");
    expect(items[1]?.textContent).toContain("purged");
    expect(items[1]?.textContent).not.toContain("due now");
    const purged = screen.getByRole("list", { name: "Recent purges" });
    expect(purged.textContent).toContain("automatically at the end of the retention period");
    expect(purged.textContent).toContain("1 of 2 stored files removed; the hourly cleanup retries the other 1.");
    expect(screen.queryByText(/Dry run/)).toBeNull();
  });

  it("says when the purge is off or a dry run", async () => {
    renderRetention({
      "GET /api/internal/system/retention": () => json(200, { evidence_days: 0, dry_run: true, candidates: [], purged: [] }),
    });
    expect(await screen.findByText(/automatic purge is off/)).toBeDefined();
    expect(screen.getByText(/Dry run/)).toBeDefined();
    expect(screen.queryByRole("heading", { name: "Due within 30 days" })).toBeNull();
    expect(screen.getByText("No engagement has been purged.")).toBeDefined();
  });

  it("reports a failure", async () => {
    renderRetention({ "GET /api/internal/system/retention": () => json(500, {}) });
    expect((await screen.findByRole("alert")).textContent).toContain("could not be loaded");
  });

  it("words the reports", () => {
    expect(deletedText({ deleted: { findings: 0, files: 0 }, files: 0 })).toContain("Nothing but");
    expect(blobText({ deleted: {}, files: 0 })).toBe("No stored files.");
    expect(blobText({ deleted: {}, files: 3 })).toContain("not confirmed");
    expect(blobText({ deleted: {}, files: 3, blobs: { removed: 3, failed: 0 } })).toBe("All 3 stored files removed.");
    expect(purgedByText({ mode: "manual", by: { id: ids[0] ?? "", display_name: "Ada" } })).toBe("Ada");
    expect(purgedByText({ mode: "manual" })).toBe("an admin");
  });
});
