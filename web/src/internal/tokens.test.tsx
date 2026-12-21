import { QueryClient, QueryClientProvider } from "@tanstack/react-query";
import { fireEvent, render, screen, waitFor, within } from "@testing-library/react";
import type { ReactNode } from "react";
import { afterEach, describe, expect, it, vi } from "vitest";
import { bodiesOf, json, problem, stubApi } from "../shared/test-api";
import { noTokens, tokenFallback } from "./test-tokens";
import { OwnTokensSection, tokenErrorMessage, UserTokensSection } from "./tokens";

const secret = `pmx_${"A".repeat(43)}`;
const token = {
  id: "01936d2e-0000-7000-8000-000000000001",
  name: "CI pipeline",
  scope: "write",
  created_at: "2026-11-01T10:00:00Z",
  expires_at: "2026-12-01T10:00:00Z",
};

function wrap(children: ReactNode) {
  const client = new QueryClient({ defaultOptions: { queries: { retry: false } } });
  return render(<QueryClientProvider client={client}>{children}</QueryClientProvider>);
}

afterEach(() => {
  vi.unstubAllGlobals();
});

describe("own API tokens", () => {
  it("loads with the fallback of other tests", async () => {
    stubApi({}, tokenFallback);
    wrap(<OwnTokensSection />);
    expect(await screen.findByText("No API tokens.")).toBeTruthy();
  });

  it("lists, creates (showing the secret once) and revokes", async () => {
    let items: unknown[] = [token];
    const fetchMock = stubApi({
      "GET /api/internal/session/tokens": () => json(200, { ...noTokens, items }),
      "POST /api/internal/session/tokens": () => {
        items = [token, { ...token, id: "01936d2e-0000-7000-8000-000000000002", name: "laptop", scope: "read" }];
        return json(201, { token: items[1], secret });
      },
      "DELETE /api/internal/session/tokens/01936d2e-0000-7000-8000-000000000001": () => {
        items = items.slice(1);
        return new Response(null, { status: 204 });
      },
    });
    wrap(<OwnTokensSection />);
    expect(await screen.findByText("CI pipeline")).toBeTruthy();
    expect(screen.getByText("Never")).toBeTruthy();

    fireEvent.change(screen.getByLabelText("Token name"), { target: { value: " laptop " } });
    fireEvent.change(screen.getByLabelText("Expires in (days)"), { target: { value: "7" } });
    fireEvent.click(screen.getByRole("button", { name: "Create token" }));
    const region = await screen.findByRole("region", { name: "New API token" });
    expect(within(region).getByTestId("new-token").textContent).toBe(secret);
    expect(await bodiesOf(fetchMock, "POST /api/internal/session/tokens")).toEqual([
      { name: "laptop", scope: "read", expires_in_days: 7 },
    ]);
    fireEvent.click(within(region).getByRole("button", { name: "Done" }));
    expect(screen.queryByText(secret)).toBeNull();

    fireEvent.click(screen.getByRole("button", { name: "Revoke CI pipeline" }));
    expect((await screen.findByRole("status")).textContent).toContain("was revoked");
    await waitFor(() => {
      expect(screen.queryByText("CI pipeline")).toBeNull();
    });
  });

  it("explains a refused creation", async () => {
    stubApi({
      "GET /api/internal/session/tokens": () => json(200, noTokens),
      "POST /api/internal/session/tokens": () => problem(409, "too_many_tokens"),
    });
    wrap(<OwnTokensSection />);
    await screen.findByText("No API tokens.");
    fireEvent.change(screen.getByLabelText("Token name"), { target: { value: "x" } });
    fireEvent.click(screen.getByRole("button", { name: "Create token" }));
    expect((await screen.findByRole("alert")).textContent).toContain("as many tokens as allowed");
  });
});

describe("a user's API tokens (admin)", () => {
  it("lists and revokes", async () => {
    const uid = "01936d2e-0000-7000-8000-0000000000aa";
    const fetchMock = stubApi({
      [`GET /api/internal/users/${uid}/tokens`]: () => json(200, { ...noTokens, items: [token] }),
      [`DELETE /api/internal/users/${uid}/tokens/${token.id}`]: () => new Response(null, { status: 204 }),
    });
    wrap(<UserTokensSection userId={uid} />);
    fireEvent.click(await screen.findByRole("button", { name: "Revoke CI pipeline" }));
    expect((await screen.findByRole("status")).textContent).toContain("was revoked");
    expect(fetchMock.mock.calls.some((c) => c[0].method === "DELETE")).toBe(true);
  });
});

describe("tokenErrorMessage", () => {
  it.each([
    [{ status: 409, code: "too_many_tokens", violations: [] }, "as many tokens"],
    [{ status: 400, code: "invalid_field", field: "name", violations: [] }, "name"],
    [{ status: 400, code: "invalid_field", field: "expires_in_days", violations: [] }, "lifetime"],
    [{ status: 404, code: undefined, violations: [] }, "does not exist"],
    [{ status: 500, code: undefined, violations: [] }, "try again"],
  ])("%o", (p, text) => {
    expect(tokenErrorMessage(p)).toContain(text);
  });
});
