import { QueryClient, QueryClientProvider } from "@tanstack/react-query";
import { createMemoryHistory, createRootRoute, createRoute, createRouter, Outlet, RouterProvider } from "@tanstack/react-router";
import { render, screen, within } from "@testing-library/react";
import { describe, expect, it } from "vitest";
import { json, stubApi } from "../shared/test-api";
import { HomePage } from "./home";

const t = "2026-11-17T09:00:00Z";
const g = (name: string, state: string, open: [number, number, number, number, number], updated = t) => ({
  id: `0190a5e4-7b1c-7d2e-8f3a-${String(name.length).padStart(12, "0")}`,
  name,
  client: { name: "ACME Ltd" },
  owner: { id: "0190a5e4-7b1c-7d2e-8f3a-123456789abc", display_name: "Ada" },
  report_locale: "en",
  state,
  version: 1,
  created_at: t,
  updated_at: updated,
  open_findings: { critical: open[0], high: open[1], medium: open[2], low: open[3], info: open[4] },
});

function renderHome() {
  const root = createRootRoute({ component: Outlet });
  const index = createRoute({ getParentRoute: () => root, path: "/", component: () => <HomePage name="Ada" /> });
  const router = createRouter({ routeTree: root.addChildren([index]), history: createMemoryHistory({ initialEntries: ["/"] }) });
  const client = new QueryClient({ defaultOptions: { queries: { retry: false } } });
  render(
    <QueryClientProvider client={client}>
      <RouterProvider router={router} />
    </QueryClientProvider>,
  );
}

describe("home page", () => {
  it("sums up the active engagements and their open findings", async () => {
    stubApi({
      "GET /api/internal/engagements": () =>
        json(200, {
          engagements: [
            g("Web", "testing", [1, 2, 0, 1, 0]),
            g("API test", "reporting", [0, 1, 3, 0, 0], "2026-11-18T09:00:00Z"),
            g("Old engagement", "closed", [5, 5, 0, 0, 0]),
          ],
        }),
    });
    renderHome();
    expect(await screen.findByRole("heading", { name: "Welcome, Ada" })).toBeDefined();
    const value = (label: string) => screen.getByText(label).nextElementSibling?.textContent;
    expect(await screen.findByText("Active engagements")).toBeDefined();
    expect(value("Active engagements")).toBe("2");
    expect(value("In testing")).toBe("1");
    expect(value("Open findings")).toBe("8");
    expect(value("Critical and high")).toBe("4");
    // Closed engagements are left out; the most recently changed comes first.
    const items = within(screen.getByRole("region", { name: "Recently changed" })).getAllByRole("listitem");
    expect(items.map((li) => li.querySelector("button")?.textContent)).toEqual(["API test", "Web"]);
  });
});
