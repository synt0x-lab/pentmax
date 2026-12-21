import { QueryClient, QueryClientProvider } from "@tanstack/react-query";
import { createMemoryHistory, RouterProvider } from "@tanstack/react-router";
import { fireEvent, render, screen, within } from "@testing-library/react";
import { describe, expect, it } from "vitest";
import { bodiesOf, json, problem, stubApi, type Handler } from "../shared/test-api";
import { tokenFallback } from "./test-tokens";

const stubApiT = (handlers: Record<string, Handler>) => stubApi(handlers, tokenFallback);
import { createAppRouter } from "./router";

const ada = { id: "0190a5e4-7b1c-7d2e-8f3a-123456789abc", email: "ada@example.test", display_name: "Ada", role: "admin" };
const pete = { id: "0190a5e4-7b1c-7d2e-8f3a-123456789abd", email: "pete@example.test", display_name: "Pete", role: "pentester" };
const session = (user: object, state = "full") => ({ user, state, password_change_required: state === "partial" });

function renderAt(path: string) {
  const router = createAppRouter(createMemoryHistory({ initialEntries: [path] }));
  render(
    <QueryClientProvider client={new QueryClient({ defaultOptions: { queries: { retry: false } } })}>
      <RouterProvider router={router} />
    </QueryClientProvider>,
  );
}

function changePassword(current: string, next: string, repeat = next) {
  fireEvent.change(screen.getByLabelText("Current password"), { target: { value: current } });
  fireEvent.change(screen.getByLabelText("New password"), { target: { value: next } });
  fireEvent.change(screen.getByLabelText("Repeat new password"), { target: { value: repeat } });
  fireEvent.click(screen.getByRole("button", { name: "Change password" }));
}

describe("password change", () => {
  it("confines a partial session to the forced password change", async () => {
    const fetchMock = stubApiT({
      "GET /api/internal/session": () => json(200, session(pete, "partial")),
      "PUT /api/internal/session/password": () => json(200, session(pete)),
    });
    renderAt("/about");
    expect(await screen.findByRole("heading", { name: "Choose a new password" })).toBeDefined();
    expect(screen.queryByRole("navigation", { name: "Main" })).toBeNull();
    expect(screen.queryByRole("heading", { name: "About Pentmax" })).toBeNull();

    changePassword("temporary password 1", "copper heron sings 9 old tunes");
    expect(await screen.findByRole("heading", { name: "About Pentmax" })).toBeDefined();
    expect(await bodiesOf(fetchMock, "PUT /api/internal/session/password")).toEqual([
      { current_password: "temporary password 1", new_password: "copper heron sings 9 old tunes" },
    ]);
  });

  it("checks that the new passwords match before sending", async () => {
    const fetchMock = stubApiT({ "GET /api/internal/session": () => json(200, session(pete, "partial")) });
    renderAt("/");
    await screen.findByRole("heading", { name: "Choose a new password" });
    changePassword("temporary password 1", "copper heron sings 9 old tunes", "something else entirely");
    expect((await screen.findByRole("alert")).textContent).toBe("The new passwords do not match.");
    expect(fetchMock.mock.calls.some((c) => c[0].method === "PUT")).toBe(false);
  });

  it.each([
    [problem(400, "password_policy", { violations: ["too_short", "common"] }), "The new password is shorter than 12 characters and is too common and easy to guess."],
    [problem(400, "same_password"), "The new password must differ from the current one."],
    [problem(403, "invalid_password"), "The current password is incorrect."],
    [problem(429, "account_locked"), "Too many failed attempts. Your account is locked for a few minutes."],
  ])("explains a rejected change (%#)", async (response, message) => {
    stubApiT({
      "GET /api/internal/session": () => json(200, session(pete)),
      "PUT /api/internal/session/password": () => response.clone(),
    });
    renderAt("/account");
    await screen.findByRole("heading", { name: "Change your password" });
    changePassword("violet otter balances 42 teacups", "copper heron sings 9 old tunes");
    expect((await screen.findByRole("alert")).textContent).toBe(message);
    expect(screen.getByLabelText<HTMLInputElement>("Current password").value).toBe("");
  });

  it("confirms a successful change on the account page", async () => {
    stubApiT({
      "GET /api/internal/session": () => json(200, session(pete)),
      "PUT /api/internal/session/password": () => json(200, session(pete)),
    });
    renderAt("/account");
    await screen.findByRole("heading", { name: "Change your password" });
    changePassword("violet otter balances 42 teacups", "copper heron sings 9 old tunes");
    expect((await screen.findByRole("status")).textContent).toContain("signed out on all other devices");
    expect(screen.getByLabelText<HTMLInputElement>("New password").value).toBe("");
  });
});

describe("navigation", () => {
  it("shows the Users page to admins only", async () => {
    stubApiT({ "GET /api/internal/session": () => json(200, session(pete)) });
    renderAt("/users");
    const nav = await screen.findByRole("navigation", { name: "Main" });
    expect(within(nav).queryByRole("link", { name: "Users" })).toBeNull();
    expect(screen.getByRole("heading", { name: "Page not found" })).toBeDefined();
  });

  it("links admins to the Users page", async () => {
    stubApiT({
      "GET /api/internal/session": () => json(200, session(ada)),
      "GET /api/internal/users": () => json(200, { users: [] }),
    });
    renderAt("/");
    const nav = await screen.findByRole("navigation", { name: "Main" });
    fireEvent.click(within(nav).getByRole("link", { name: "Users" }));
    expect(await screen.findByRole("heading", { name: "Users" })).toBeDefined();
  });
});
