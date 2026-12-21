import { QueryClient, QueryClientProvider } from "@tanstack/react-query";
import { fireEvent, render, screen } from "@testing-library/react";
import { describe, expect, it } from "vitest";
import { bodiesOf, json, problem, stubApi } from "../shared/test-api";
import { reviewErrorMessage, SettingsPage, statusWarningText } from "./review";

const t = "2026-11-18T09:00:00Z";

function renderSettings(handlers: Parameters<typeof stubApi>[0]) {
  const fetchMock = stubApi(handlers);
  render(
    <QueryClientProvider client={new QueryClient({ defaultOptions: { queries: { retry: false } } })}>
      <SettingsPage />
    </QueryClientProvider>,
  );
  return fetchMock;
}

describe("settings page", () => {
  it("turns review on after the password is confirmed", async () => {
    let puts = 0;
    const fetchMock = renderSettings({
      "GET /api/internal/settings": () => json(200, { review_required: false, version: 3, updated_at: t }),
      "PUT /api/internal/settings": () => {
        puts++;
        return puts === 1
          ? problem(403, "reauthentication_required")
          : json(200, { review_required: true, version: 4, updated_at: t, updated_by: { id: "u", display_name: "Ada" } });
      },
      "POST /api/internal/session/reauthenticate": () => json(204, null),
    });
    expect(await screen.findByText(/Not required/)).toBeDefined();
    fireEvent.click(screen.getByRole("button", { name: "Require review" }));
    const dialog = await screen.findByRole("dialog", { name: "Confirm it is you" });
    // The password dialog is not inside another form.
    expect(dialog.closest("form")).toBeNull();
    fireEvent.change(screen.getByLabelText("Your password"), { target: { value: "secret" } });
    fireEvent.change(screen.getByLabelText("Authentication code"), { target: { value: "123456" } });
    fireEvent.click(screen.getByRole("button", { name: "Confirm" }));
    expect((await screen.findByRole("status")).textContent).toContain("Review is now required");
    expect(screen.getByRole("button", { name: "Stop requiring review" })).toBeDefined();
    expect(screen.getByText(/Last changed by Ada/)).toBeDefined();
    expect(await bodiesOf(fetchMock, "PUT /api/internal/settings")).toEqual([{ review_required: true }, { review_required: true }]);
    const ifMatch = fetchMock.mock.calls.map((c) => c[0]).filter((r) => r.method === "PUT").map((r) => r.headers.get("If-Match"));
    expect(ifMatch).toEqual(['"3"', '"3"']);
  });

  it("reports a concurrent change", async () => {
    renderSettings({
      "GET /api/internal/settings": () => json(200, { review_required: true, version: 3, updated_at: t }),
      "PUT /api/internal/settings": () => problem(412, "version_mismatch"),
    });
    fireEvent.click(await screen.findByRole("button", { name: "Stop requiring review" }));
    expect((await screen.findByRole("alert")).textContent).toContain("Another admin changed the settings");
  });
});

describe("review texts", () => {
  it("explains refusals and warnings", () => {
    const p = { status: 409, violations: [] };
    expect(reviewErrorMessage({ ...p, code: "approver_is_editor" })).toContain("cannot approve");
    expect(reviewErrorMessage({ ...p, code: "finding_locked" })).toContain("Return or reopen");
    expect(reviewErrorMessage({ status: 403, code: "not_comment_author", violations: [] })).toContain("author of a comment");
    expect(reviewErrorMessage({ status: 400, code: "invalid_field", field: "body", reason: "too_long", violations: [] })).toContain("10,000");
    const f = { assets: [{ type: "ip" as const, value: "10.0.0.9", ports: "", coverage: "not_in_scope" as const, acknowledged: false }] };
    expect(statusWarningText("asset.not_in_scope@0", f)).toBe("Affected asset 1 (10.0.0.9) is not covered by the scope now.");
    expect(statusWarningText("finding.translation_needed", f)).toContain("translation");
  });
});
