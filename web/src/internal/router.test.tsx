import { QueryClient, QueryClientProvider } from "@tanstack/react-query";
import { createMemoryHistory, RouterProvider } from "@tanstack/react-router";
import { fireEvent, render, screen } from "@testing-library/react";
import { describe, expect, it, vi } from "vitest";
import { createAppRouter } from "./router";

const user = { id: "0190a5e4-7b1c-7d2e-8f3a-123456789abc", email: "ada@example.test", display_name: "Ada", role: "admin" };
const full = { user, state: "full", password_change_required: false };

function renderAt(path: string) {
  const router = createAppRouter(createMemoryHistory({ initialEntries: [path] }));
  const queryClient = new QueryClient({ defaultOptions: { queries: { retry: false } } });
  render(
    <QueryClientProvider client={queryClient}>
      <RouterProvider router={router} />
    </QueryClientProvider>,
  );
}

function json(status: number, body: unknown, contentType = "application/json"): Response {
  return new Response(status === 204 ? null : JSON.stringify(body), {
    status,
    headers: { "Content-Type": contentType },
  });
}

const unauthorized = () => json(401, { type: "about:blank", title: "Unauthorized", status: 401 }, "application/problem+json");

/** Stubs fetch with a handler per "METHOD path". */
function stubApi(handlers: Record<string, () => Response>) {
  const fetchMock = vi.fn<(input: Request) => Promise<Response>>((req) => {
    const key = `${req.method} ${new URL(req.url).pathname}`;
    const h = handlers[key];
    return Promise.resolve(h === undefined ? json(404, {}) : h());
  });
  vi.stubGlobal("fetch", fetchMock);
  return fetchMock;
}

function fillAndSubmit(email: string, password: string) {
  fireEvent.change(screen.getByLabelText("E-mail address"), { target: { value: email } });
  fireEvent.change(screen.getByLabelText("Password"), { target: { value: password } });
  fireEvent.click(screen.getByRole("button", { name: "Sign in" }));
}

describe("internal app", () => {
  it("shows the sign-in form without a session, on every route", async () => {
    const fetchMock = stubApi({ "GET /api/internal/session": unauthorized });
    renderAt("/about");
    expect(await screen.findByRole("heading", { name: "Sign in to Pentmax" })).toBeDefined();
    expect(screen.queryByRole("heading", { name: "About Pentmax" })).toBeNull();

    const request = fetchMock.mock.calls[0]?.[0];
    expect(request?.url).toBe(new URL("/api/internal/session", window.location.origin).href);
    expect(request?.credentials).toBe("same-origin");
  });

  it("signs in with a JSON request and shows the application", async () => {
    const fetchMock = stubApi({
      "GET /api/internal/session": unauthorized,
      "POST /api/internal/session": () => json(201, full),
    });
    renderAt("/");
    await screen.findByRole("heading", { name: "Sign in to Pentmax" });
    fillAndSubmit("ada@example.test", "correct horse battery staple");

    expect(await screen.findByRole("heading", { name: "Welcome, Ada" })).toBeDefined();
    const post = fetchMock.mock.calls.map((c) => c[0]).find((r) => r.method === "POST");
    expect(post?.headers.get("Content-Type")).toBe("application/json");
    expect(await post?.json()).toEqual({ email: "ada@example.test", password: "correct horse battery staple" });
  });

  it("shows one generic message for every rejected sign-in and clears the password", async () => {
    stubApi({
      "GET /api/internal/session": unauthorized,
      "POST /api/internal/session": unauthorized,
    });
    renderAt("/");
    await screen.findByRole("heading", { name: "Sign in to Pentmax" });
    fillAndSubmit("ada@example.test", "wrong password here");

    expect((await screen.findByRole("alert")).textContent).toBe("The e-mail address or password is incorrect.");
    expect(screen.getByLabelText<HTMLInputElement>("Password").value).toBe("");
    expect(screen.getByLabelText<HTMLInputElement>("E-mail address").value).toBe("ada@example.test");
  });

  it("explains rate limiting", async () => {
    stubApi({
      "GET /api/internal/session": unauthorized,
      "POST /api/internal/session": () => json(429, { status: 429 }, "application/problem+json"),
    });
    renderAt("/");
    await screen.findByRole("heading", { name: "Sign in to Pentmax" });
    fillAndSubmit("ada@example.test", "whatever password");
    expect((await screen.findByRole("alert")).textContent).toContain("Too many sign-in attempts");
  });

  it("signs out and returns to the sign-in form", async () => {
    let signedIn = true;
    const fetchMock = stubApi({
      "GET /api/internal/session": () => (signedIn ? json(200, full) : unauthorized()),
      "DELETE /api/internal/session": () => {
        signedIn = false;
        return json(204, null);
      },
    });
    renderAt("/");
    fireEvent.click(await screen.findByRole("button", { name: "Sign out" }));
    expect(await screen.findByRole("heading", { name: "Sign in to Pentmax" })).toBeDefined();
    expect(fetchMock.mock.calls.some((c) => c[0].method === "DELETE")).toBe(true);
  });

  it("renders user-controlled text as text, not markup", async () => {
    const payload = "<img src=x onerror=alert(1)>";
    stubApi({ "GET /api/internal/session": () => json(200, { ...full, user: { ...user, display_name: payload } }) });
    renderAt("/");
    const heading = await screen.findByRole("heading", { name: `Welcome, ${payload}` });
    expect(heading.querySelector("img")).toBeNull();
  });

  it("shows an error for unexpected responses", async () => {
    stubApi({
      "GET /api/internal/session": () => json(500, { status: 500 }, "application/problem+json"),
    });
    renderAt("/");
    expect(await screen.findByRole("heading", { name: "Something went wrong" })).toBeDefined();
  });

  it("renders the about page when signed in", async () => {
    stubApi({ "GET /api/internal/session": () => json(200, full) });
    renderAt("/about");
    expect(await screen.findByRole("heading", { name: "About Pentmax" })).toBeDefined();
  });

  it("renders a not-found page for unknown routes", async () => {
    stubApi({ "GET /api/internal/session": () => json(200, full) });
    renderAt("/no/such/page");
    expect(await screen.findByRole("heading", { name: "Page not found" })).toBeDefined();
  });
});
