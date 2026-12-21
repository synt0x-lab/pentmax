import { QueryClient, QueryClientProvider } from "@tanstack/react-query";
import { createMemoryHistory, RouterProvider } from "@tanstack/react-router";
import { fireEvent, render, screen } from "@testing-library/react";
import { describe, expect, it } from "vitest";
import { bodiesOf, json, problem, stubApi } from "../shared/test-api";
import { createPortalRouter } from "./router";

function renderAt(path: string) {
  const router = createPortalRouter(createMemoryHistory({ initialEntries: [path] }));
  render(
    <QueryClientProvider client={new QueryClient({ defaultOptions: { queries: { retry: false } } })}>
      <RouterProvider router={router} />
    </QueryClientProvider>,
  );
}


const unauthorized = () =>
  new Response("{}", { status: 401, headers: { "Content-Type": "application/problem+json" } });

describe("portal", () => {
  it("uses the portal API and shows the portal sign-in form", async () => {
    const fetchMock = stubApi({ "GET /api/portal/session": unauthorized });
    renderAt("/portal/");
    expect(await screen.findByRole("heading", { name: "Sign in to the client portal" })).toBeDefined();
    expect(fetchMock.mock.calls[0]?.[0].url).toBe(new URL("/api/portal/session", window.location.origin).href);
  });

  it("signs in against the portal API", async () => {
    const fetchMock = stubApi({
      "GET /api/portal/session": unauthorized,
      "POST /api/portal/session": () =>
        new Response(JSON.stringify({ user: { email: "carol@client.test", display_name: "Carol" }, state: "full", password_change_required: false }), {
          status: 201,
          headers: { "Content-Type": "application/json" },
        }),
    });
    renderAt("/portal/");
    await screen.findByRole("heading", { name: "Sign in to the client portal" });
    fireEvent.change(screen.getByLabelText("E-mail address"), { target: { value: "carol@client.test" } });
    fireEvent.change(screen.getByLabelText("Password"), { target: { value: "amber falcon reads maps" } });
    fireEvent.click(screen.getByRole("button", { name: "Sign in" }));

    expect(await screen.findByRole("heading", { name: "Welcome, Carol" })).toBeDefined();
    expect(fetchMock.mock.calls.every((c) => new URL(c[0].url).pathname.startsWith("/api/portal/"))).toBe(true);
  });

  it("requires the password change after an admin-set password", async () => {
    const carol = { email: "carol@client.test", display_name: "Carol" };
    const fetchMock = stubApi({
      "GET /api/portal/session": () => json(200, { user: carol, state: "partial", password_change_required: true }),
      "PUT /api/portal/session/password": () => json(200, { user: carol, state: "full", password_change_required: false }),
    });
    renderAt("/portal/");
    expect(await screen.findByRole("heading", { name: "Choose a new password" })).toBeDefined();
    fireEvent.change(screen.getByLabelText("Current password"), { target: { value: "temporary password 1" } });
    fireEvent.change(screen.getByLabelText("New password"), { target: { value: "copper heron sings 9 old tunes" } });
    fireEvent.change(screen.getByLabelText("Repeat new password"), { target: { value: "copper heron sings 9 old tunes" } });
    fireEvent.click(screen.getByRole("button", { name: "Change password" }));

    expect(await screen.findByRole("heading", { name: "Welcome, Carol" })).toBeDefined();
    expect(await bodiesOf(fetchMock, "PUT /api/portal/session/password")).toEqual([
      { current_password: "temporary password 1", new_password: "copper heron sings 9 old tunes" },
    ]);
  });

  it("links to the account page for changing the password", async () => {
    stubApi({
      "GET /api/portal/session": () =>
        json(200, { user: { email: "carol@client.test", display_name: "Carol" }, state: "full", password_change_required: false }),
    });
    renderAt("/portal/");
    fireEvent.click(await screen.findByRole("link", { name: "Carol" }));
    expect(await screen.findByRole("heading", { name: "Change your password" })).toBeDefined();
  });
});

describe("portal second factor", () => {
  it("verifies the second factor against the portal API", async () => {
    const carol = { email: "carol@client.test", display_name: "Carol" };
    const fetchMock = stubApi({
      "GET /api/portal/session": () =>
        json(200, { user: carol, state: "partial", pending_step: "mfa_verification", password_change_required: false, has_mfa: true }),
      "POST /api/portal/session/mfa/verify": () => json(200, { user: carol, state: "full", password_change_required: false, has_mfa: true }),
    });
    renderAt("/portal/");
    await screen.findByRole("heading", { name: "Two-step verification" });
    fireEvent.change(screen.getByLabelText("Authentication code"), { target: { value: "123456" } });
    fireEvent.click(screen.getByRole("button", { name: "Verify" }));
    expect(await screen.findByRole("heading", { name: "Welcome, Carol" })).toBeDefined();
    expect(await bodiesOf(fetchMock, "POST /api/portal/session/mfa/verify")).toEqual([{ method: "totp", code: "123456" }]);
  });
});

describe("portal invitation", () => {
  const token = "A".repeat(43);
  const carol = { email: "carol@client.test", display_name: "Carol" };

  it("creates the account from the link and continues with the second factor", async () => {
    window.history.replaceState(null, "", `/portal/invite#${token}`);
    const fetchMock = stubApi({
      "POST /api/portal/invitation/inspect": () =>
        json(200, { email: "carol@client.test", display_name: "Carol Client", expires_at: "2026-11-23T10:00:00Z" }),
      "POST /api/portal/invitation/accept": () =>
        json(201, { user: carol, state: "partial", pending_step: "mfa_enrolment", password_change_required: false, has_mfa: false }),
      "GET /api/portal/session/mfa": () => json(200, { totp: false, security_keys: [], recovery_codes_left: 0 }),
    });
    renderAt(`/portal/invite#${token}`);
    expect(await screen.findByRole("heading", { name: "Set up your portal account" })).toBeDefined();
    // The token leaves the address bar at once.
    expect(window.location.hash).toBe("");
    expect(screen.getByLabelText("Your name")).toHaveProperty("value", "Carol Client");
    fireEvent.change(screen.getByLabelText("Your name"), { target: { value: "Carol" } });
    fireEvent.change(screen.getByLabelText(/^Password/), { target: { value: "copper heron sings 9 old tunes" } });
    fireEvent.change(screen.getByLabelText("Repeat password"), { target: { value: "copper heron sings 9 old tunes" } });
    fireEvent.click(screen.getByRole("button", { name: "Create account" }));

    expect(await screen.findByRole("heading", { name: "Set up two-step verification" })).toBeDefined();
    expect(await bodiesOf(fetchMock, "POST /api/portal/invitation/inspect")).toEqual([{ token }]);
    expect(await bodiesOf(fetchMock, "POST /api/portal/invitation/accept")).toEqual([
      { token, password: "copper heron sings 9 old tunes", display_name: "Carol" },
    ]);
    // The token never appears in a URL.
    expect(fetchMock.mock.calls.some((c) => c[0].url.includes(token))).toBe(false);
  });

  it("explains an unusable link", async () => {
    window.history.replaceState(null, "", `/portal/invite#${token}`);
    stubApi({ "POST /api/portal/invitation/inspect": () => problem(404, "invitation_invalid") });
    renderAt(`/portal/invite#${token}`);
    expect(await screen.findByText(/This invitation link cannot be used/)).toBeDefined();
  });

  it("shows password policy violations", async () => {
    window.history.replaceState(null, "", `/portal/invite#${token}`);
    stubApi({
      "POST /api/portal/invitation/inspect": () =>
        json(200, { email: "carol@client.test", display_name: "Carol", expires_at: "2026-11-23T10:00:00Z" }),
      "POST /api/portal/invitation/accept": () => problem(400, "password_policy", { violations: ["common"] }),
    });
    renderAt(`/portal/invite#${token}`);
    await screen.findByRole("heading", { name: "Set up your portal account" });
    fireEvent.change(screen.getByLabelText(/^Password/), { target: { value: "password1234" } });
    fireEvent.change(screen.getByLabelText("Repeat password"), { target: { value: "password1234" } });
    fireEvent.click(screen.getByRole("button", { name: "Create account" }));
    expect((await screen.findByRole("alert")).textContent).toBe("The password is too common and easy to guess.");
  });
});

describe("portal engagements", () => {
  it("lists the organization's engagements and opens one", async () => {
    const carol = { email: "carol@client.test", display_name: "Carol" };
    const web = { id: "01a1f80f-1523-7555-9ea9-10f27f063244", name: "Web application", state: "testing", state_changed_at: "2026-11-02T09:00:00Z" };
    stubApi({
      "GET /api/portal/session": () => json(200, { user: carol, state: "full", password_change_required: false, has_mfa: true }),
      "GET /api/portal/engagements": () => json(200, { engagements: [web] }),
      [`GET /api/portal/engagements/${web.id}`]: () => json(200, web),
    });
    renderAt("/portal/");
    fireEvent.click(await screen.findByRole("link", { name: "Web application" }));
    expect(await screen.findByRole("heading", { name: "Web application" })).toBeDefined();
    expect(screen.getByText(/^Testing since/)).toBeDefined();
  });
});