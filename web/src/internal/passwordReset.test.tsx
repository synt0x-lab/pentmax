import { QueryClient, QueryClientProvider } from "@tanstack/react-query";
import { createMemoryHistory, RouterProvider } from "@tanstack/react-router";
import { fireEvent, render, screen } from "@testing-library/react";
import { describe, expect, it } from "vitest";
import { bodiesOf, json, problem, stubApi } from "../shared/test-api";
import { createAppRouter } from "./router";

function renderAt(path: string) {
  const history = createMemoryHistory({ initialEntries: [path] });
  render(
    <QueryClientProvider client={new QueryClient({ defaultOptions: { queries: { retry: false } } })}>
      <RouterProvider router={createAppRouter(history)} />
    </QueryClientProvider>,
  );
  return history;
}

const unauthorized = () => problem(401);
const token = "R".repeat(43);

describe("password reset", () => {
  it("offers the reset on the sign-in form only when mail is configured", async () => {
    stubApi({ "GET /api/internal/session": unauthorized, "GET /api/internal/password-reset": () => json(200, { available: true }) });
    renderAt("/");
    fireEvent.click(await screen.findByRole("link", { name: "Forgot your password?" }));
    expect(await screen.findByRole("heading", { name: "Reset your password" })).toBeDefined();
  });

  it("hides the reset without mail", async () => {
    stubApi({ "GET /api/internal/session": unauthorized, "GET /api/internal/password-reset": () => json(200, { available: false }) });
    renderAt("/");
    await screen.findByRole("heading", { name: "Sign in to Pentmax" });
    expect(screen.queryByRole("link", { name: "Forgot your password?" })).toBeNull();
  });

  it("answers every address alike", async () => {
    const fetchMock = stubApi({ "POST /api/internal/password-reset": () => json(202, {}) });
    renderAt("/forgot-password");
    fireEvent.change(await screen.findByLabelText("E-mail address"), { target: { value: "ada@example.test" } });
    fireEvent.click(screen.getByRole("button", { name: "Send link" }));
    expect(await screen.findByRole("heading", { name: "Check your e-mail" })).toBeDefined();
    expect(await bodiesOf(fetchMock, "POST /api/internal/password-reset")).toEqual([{ email: "ada@example.test" }]);
    // No session is asked for: the page is for people who cannot sign in.
    expect(fetchMock.mock.calls.some((c) => new URL(c[0].url).pathname === "/api/internal/session")).toBe(false);
  });

  it("sets the new password with the token of the link", async () => {
    window.history.replaceState(null, "", `/reset-password#${token}`);
    const fetchMock = stubApi({ "POST /api/internal/password-reset/confirm": () => new Response(null, { status: 204 }) });
    renderAt("/reset-password");
    fireEvent.change(await screen.findByLabelText(/^New password/), { target: { value: "copper heron folds 17 maps" } });
    // The token left the address bar at once.
    expect(window.location.hash).toBe("");
    fireEvent.change(screen.getByLabelText("Repeat new password"), { target: { value: "copper heron folds 17 maps" } });
    fireEvent.click(screen.getByRole("button", { name: "Set new password" }));
    expect(await screen.findByRole("heading", { name: "Password changed" })).toBeDefined();
    expect(await bodiesOf(fetchMock, "POST /api/internal/password-reset/confirm")).toEqual([
      { token, password: "copper heron folds 17 maps" },
    ]);
    expect(fetchMock.mock.calls.some((c) => c[0].url.includes(token))).toBe(false);
  });

  it("opens an engagement from a notification link", async () => {
    stubApi(
      {
        "GET /api/internal/session": () =>
          json(200, {
            user: { id: "0190a5e4-7b1c-7d2e-8f3a-123456789abc", email: "ada@example.test", display_name: "Ada", role: "admin" },
            state: "full",
            password_change_required: false,
          }),
      },
      () => problem(404),
    );
    const history = renderAt("/engagements/0190a5e4-7b1c-7d2e-8f3a-1234567890e1");
    await screen.findAllByText(/Engagement/);
    expect(history.location.pathname).toBe("/engagements");
    expect(history.location.state.open).toBe("0190a5e4-7b1c-7d2e-8f3a-1234567890e1");
  });
});
