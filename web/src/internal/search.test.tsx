import { QueryClient, QueryClientProvider } from "@tanstack/react-query";
import { createMemoryHistory, RouterProvider } from "@tanstack/react-router";
import { fireEvent, render, screen, within } from "@testing-library/react";
import { describe, expect, it } from "vitest";
import { bodiesOf, json, problem, stubApi, type Handler } from "../shared/test-api";
import { createAppRouter } from "./router";
import { highlight, rateLimitedMessage, searchErrorMessage } from "./search";

const user = { id: "0190a5e4-7b1c-7d2e-8f3a-123456789abc", email: "pete@example.test", display_name: "Pete", role: "pentester" };
const gID = "0190a5e4-7b1c-7d2e-8f3a-1234567890e1";
const fID = "0190a5e4-7b1c-7d2e-8f3a-123456789f01";

const results = {
  words: ["lockout"],
  ignored: ["no"],
  items: [
    {
      kind: "finding",
      id: fID,
      title: "Missing lockout",
      excerpt: "The login has no lockout <b>at all</b>.",
      field: "description",
      engagement_id: gID,
      engagement_name: "Web",
      severity: "high",
      status: "draft",
      updated_at: "2026-11-27T09:00:00Z",
    },
  ],
  more: ["finding"],
};

function renderApp(handlers: Record<string, Handler>) {
  const fetchMock = stubApi({
    "GET /api/internal/session": () => json(200, { user, state: "full", password_change_required: false }),
    ...handlers,
  });
  const history = createMemoryHistory({ initialEntries: ["/"] });
  render(
    <QueryClientProvider client={new QueryClient({ defaultOptions: { queries: { retry: false } } })}>
      <RouterProvider router={createAppRouter(history)} />
    </QueryClientProvider>,
  );
  return { fetchMock, history };
}

async function searchFor(text: string) {
  const box = await screen.findByRole("searchbox", { name: "Search" });
  fireEvent.change(box, { target: { value: text } });
  fireEvent.submit(box);
}

describe("search", () => {
  it("posts the words and keeps them out of the URL", async () => {
    const { fetchMock, history } = renderApp({ "POST /api/internal/search": () => json(200, results) });
    await searchFor("no lockout");
    const result = await screen.findByRole("button", { name: "Missing lockout" });
    expect(await bodiesOf(fetchMock, "POST /api/internal/search")).toEqual([{ query: "no lockout" }]);
    expect(history.location.pathname).toBe("/search");
    expect(history.location.search).toBe("");
    expect(history.location.href).not.toContain("lockout");
    expect(screen.getByText(/Ignored \(too short or too common\): no/)).toBeDefined();
    expect(screen.getByText(/Only the 20 most recently changed are shown/)).toBeDefined();
    // The excerpt is text: markup in it is shown, never interpreted.
    const excerpt = screen.getByText(/at all/);
    expect(excerpt.textContent).toContain("<b>at all</b>");
    expect(within(excerpt).getByText("lockout").tagName).toBe("MARK");
    expect(result).toBeDefined();
  });

  it("shows why a search was refused", async () => {
    renderApp({ "POST /api/internal/search": () => problem(400, "invalid_field", { field: "query", reason: "too_many" }) });
    await searchFor("a b c d e f g h i j k");
    expect((await screen.findByRole("alert")).textContent).toBe("Search for at most 10 words or phrases.");
  });

  it("says when to try again after too many searches", async () => {
    renderApp({
      "POST /api/internal/search": () => {
        const r = problem(429, "rate_limited");
        r.headers.set("Retry-After", "12");
        return r;
      },
    });
    await searchFor("acme");
    expect((await screen.findByRole("alert")).textContent).toBe("Too many searches in a short time. Try again in 12 seconds.");
    expect(rateLimitedMessage(null)).toBe("Too many searches in a short time. Try again shortly.");
    expect(rateLimitedMessage("soon")).toBe("Too many searches in a short time. Try again shortly.");
  });

  it("marks words at word starts only, case-insensitively", () => {
    const parts = highlight("Lockout and unlockout; LOCK", ["lock"]);
    const marked = parts.filter((p) => typeof p !== "string");
    expect(marked).toHaveLength(2);
    expect(parts.filter((p) => typeof p === "string").join("|")).toBe("out and unlockout; ");
    expect(searchErrorMessage("query", "required")).toBe("Enter at least 2 characters.");
  });
});
