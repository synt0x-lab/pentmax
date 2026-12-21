import { QueryClient, QueryClientProvider } from "@tanstack/react-query";
import { createMemoryHistory, RouterProvider } from "@tanstack/react-router";
import { fireEvent, render, screen, within } from "@testing-library/react";
import { describe, expect, it } from "vitest";
import { bodiesOf, json, problem, stubApi, type Handler } from "../shared/test-api";
import { tokenFallback } from "./test-tokens";

const stubApiT = (handlers: Record<string, Handler>) => stubApi(handlers, tokenFallback);
import { createAppRouter } from "./router";

const adaID = "0190a5e4-7b1c-7d2e-8f3a-123456789abc";
const bobID = "0190a5e4-7b1c-7d2e-8f3a-123456789abd";
const base = { active: true, has_password: true, password_change_required: false, failed_logins: 0, created_at: "2026-11-01T09:00:00Z" };
const ada = { ...base, id: adaID, email: "ada@example.test", display_name: "Ada", role: "admin" };
const bob = { ...base, id: bobID, email: "bob@example.test", display_name: "Bob", role: "pentester" };
const lockedBob = { ...bob, failed_logins: 5, locked_until: "2099-01-01T00:00:00Z" };

function renderUsers(handlers: Record<string, Handler>) {
  const fetchMock = stubApiT({
    "GET /api/internal/session": () =>
      json(200, { user: { id: adaID, email: ada.email, display_name: "Ada", role: "admin" }, state: "full", password_change_required: false }),
    ...handlers,
  });
  const router = createAppRouter(createMemoryHistory({ initialEntries: ["/users"] }));
  render(
    <QueryClientProvider client={new QueryClient({ defaultOptions: { queries: { retry: false } } })}>
      <RouterProvider router={router} />
    </QueryClientProvider>,
  );
  return fetchMock;
}

async function manage(email: string) {
  fireEvent.click(await screen.findByRole("button", { name: `Manage ${email}` }));
  return screen.findByRole("region", { name: email === ada.email ? "Ada" : "Bob" });
}

describe("users page", () => {
  it("lists users with their status", async () => {
    renderUsers({ "GET /api/internal/users": () => json(200, { users: [ada, { ...lockedBob, password_change_required: true }] }) });
    const row = (await screen.findByText("bob@example.test")).closest("tr");
    expect(row).not.toBeNull();
    const cells = within(row as HTMLElement);
    expect(cells.getByText(/^Locked until/)).toBeDefined();
    expect(cells.getByText("Must change password")).toBeDefined();
    expect(screen.getByText("(you)")).toBeDefined();
  });

  it("asks for the password and second factor when the server requires it and repeats the request", async () => {
    let confirmed = false;
    let users = [ada, bob];
    const fetchMock = renderUsers({
      "GET /api/internal/users": () => json(200, { users }),
      "POST /api/internal/session/reauthenticate": async (req) => {
        const body = (await req.json()) as { password: string; mfa: unknown };
        expect(body.mfa).toEqual({ method: "totp", code: "123456" });
        if (body.password !== "violet otter balances 42 teacups") {
          return problem(403, "invalid_password");
        }
        confirmed = true;
        return json(204, null);
      },
      [`POST /api/internal/users/${bobID}/deactivate`]: () => {
        if (!confirmed) {
          return problem(403, "reauthentication_required");
        }
        users = [ada, { ...bob, active: false }];
        return json(200, users[1]);
      },
    });

    const detail = await manage(bob.email);
    fireEvent.click(within(detail).getByRole("button", { name: "Deactivate" }));
    const dialog = await screen.findByRole("dialog", { name: "Confirm it is you" });

    fireEvent.change(within(dialog).getByLabelText("Your password"), { target: { value: "wrong password" } });

    fireEvent.change(within(dialog).getByLabelText("Authentication code"), { target: { value: "123456" } });
    fireEvent.click(within(dialog).getByRole("button", { name: "Confirm" }));
    expect((await within(dialog).findByRole("alert")).textContent).toBe("The password is incorrect.");

    fireEvent.change(within(dialog).getByLabelText("Your password"), { target: { value: "violet otter balances 42 teacups" } });

    fireEvent.change(within(dialog).getByLabelText("Authentication code"), { target: { value: "123456" } });
    fireEvent.click(within(dialog).getByRole("button", { name: "Confirm" }));
    expect((await screen.findByRole("status")).textContent).toContain("deactivated");
    expect(screen.queryByRole("dialog")).toBeNull();
    expect(await screen.findByText("Deactivated")).toBeDefined();
    expect(fetchMock.mock.calls.filter((c) => c[0].url.endsWith("/deactivate"))).toHaveLength(2);
  });

  it("does nothing when the password confirmation is cancelled", async () => {
    const fetchMock = renderUsers({
      "GET /api/internal/users": () => json(200, { users: [ada, bob] }),
      [`POST /api/internal/users/${bobID}/deactivate`]: () => problem(403, "reauthentication_required"),
    });
    const detail = await manage(bob.email);
    fireEvent.click(within(detail).getByRole("button", { name: "Deactivate" }));
    const dialog = await screen.findByRole("dialog");
    fireEvent.click(within(dialog).getByRole("button", { name: "Cancel" }));
    expect(screen.queryByRole("dialog")).toBeNull();
    expect(screen.queryByRole("alert")).toBeNull();
    expect(fetchMock.mock.calls.filter((c) => c[0].url.endsWith("/deactivate"))).toHaveLength(1);
  });

  it("creates a user with a temporary password", async () => {
    const fetchMock = renderUsers({
      "GET /api/internal/users": () => json(200, { users: [ada] }),
      "POST /api/internal/users": () => json(201, { ...bob, password_change_required: true }),
    });
    fireEvent.click(await screen.findByRole("button", { name: "New user" }));
    const form = screen.getByRole("region", { name: "New user" });
    fireEvent.change(within(form).getByLabelText("E-mail address"), { target: { value: "bob@example.test" } });
    fireEvent.change(within(form).getByLabelText("Display name"), { target: { value: "Bob" } });
    fireEvent.change(within(form).getByLabelText("Role"), { target: { value: "admin" } });
    fireEvent.change(within(form).getByLabelText(/^Temporary password/), { target: { value: "copper heron sings 9 old tunes" } });
    fireEvent.click(within(form).getByRole("button", { name: "Create user" }));

    expect((await screen.findByRole("status")).textContent).toContain("bob@example.test was created");
    expect(screen.queryByRole("region", { name: "New user" })).toBeNull();
    expect(await bodiesOf(fetchMock, "POST /api/internal/users")).toEqual([
      { email: "bob@example.test", display_name: "Bob", role: "admin", password: "copper heron sings 9 old tunes" },
    ]);
  });

  it("offers only internal roles", async () => {
    renderUsers({ "GET /api/internal/users": () => json(200, { users: [ada] }) });
    fireEvent.click(await screen.findByRole("button", { name: "New user" }));
    const form = screen.getByRole("region", { name: "New user" });
    const options = within(form).getAllByRole("option").map((o) => (o as HTMLOptionElement).value);
    expect(options).toEqual(["admin", "pentester"]);
  });

  it("does not offer role changes for portal accounts", async () => {
    const carol = { ...bob, id: "0190a5e4-7b1c-7d2e-8f3a-123456789abe", email: "carol@client.test", display_name: "Carol", role: "client" };
    renderUsers({ "GET /api/internal/users": () => json(200, { users: [ada, carol] }) });
    const row = (await screen.findByText("carol@client.test")).closest("tr");
    expect(within(row as HTMLElement).getByText("Client (portal)")).toBeDefined();
    fireEvent.click(screen.getByRole("button", { name: "Manage carol@client.test" }));
    const detail = await screen.findByRole("region", { name: "Carol" });
    expect(within(detail).queryByLabelText("Role")).toBeNull();
    expect(within(detail).getByText(/client portal account/)).toBeDefined();
    expect(within(detail).getByRole("button", { name: "Deactivate" })).toBeDefined();
  });

  it.each([
    [problem(409, "last_admin"), "The last active admin cannot be deactivated or demoted."],
    [problem(409, "conflict"), "The user was changed in the meantime. Check the current data and try again."],
    [problem(404), "The user no longer exists."],
    [problem(409, "surface_change"), "Portal accounts and internal accounts cannot be converted into each other."],
  ])("explains a refused change (%#)", async (response, message) => {
    renderUsers({
      "GET /api/internal/users": () => json(200, { users: [ada, bob] }),
      [`PATCH /api/internal/users/${bobID}`]: () => response.clone(),
    });
    const detail = await manage(bob.email);
    fireEvent.change(within(detail).getByLabelText("Role"), { target: { value: "admin" } });
    fireEvent.click(within(detail).getByRole("button", { name: "Change role" }));
    expect((await screen.findByRole("alert")).textContent).toBe(message);
  });

  it("explains a temporary password that violates the policy", async () => {
    renderUsers({
      "GET /api/internal/users": () => json(200, { users: [ada, bob] }),
      [`PUT /api/internal/users/${bobID}/password`]: () => problem(400, "password_policy", { violations: ["contains_context"] }),
    });
    const detail = await manage(bob.email);
    fireEvent.change(within(detail).getByLabelText("New temporary password"), { target: { value: "bob example test 1" } });
    fireEvent.click(within(detail).getByRole("button", { name: "Set password" }));
    expect((await screen.findByRole("alert")).textContent).toBe("The password is based on the e-mail address or name.");
    expect(within(detail).getByLabelText<HTMLInputElement>("New temporary password").value).toBe("");
  });

  it("offers unlock for locked accounts", async () => {
    let users = [ada, lockedBob];
    renderUsers({
      "GET /api/internal/users": () => json(200, { users }),
      [`POST /api/internal/users/${bobID}/unlock`]: () => {
        users = [ada, bob];
        return json(200, bob);
      },
    });
    const detail = await manage(bob.email);
    fireEvent.click(within(detail).getByRole("button", { name: "Unlock" }));
    expect((await screen.findByRole("status")).textContent).toBe("The account was unlocked.");
    expect(within(detail).queryByRole("button", { name: "Unlock" })).toBeNull();
  });

  it("hides changes that cannot be applied to the own account", async () => {
    renderUsers({ "GET /api/internal/users": () => json(200, { users: [ada, bob] }) });
    const detail = await manage(ada.email);
    expect(within(detail).queryByRole("button", { name: "Deactivate" })).toBeNull();
    expect(within(detail).queryByRole("button", { name: "Set password" })).toBeNull();
    expect(within(detail).getByLabelText<HTMLSelectElement>("Role").disabled).toBe(true);
    expect(within(detail).getByRole("button", { name: "Save name" })).toBeDefined();
  });
});

describe("second factors", () => {
  it("resets the second factors of another user", async () => {
    let users = [{ ...ada, mfa_enabled: true }, { ...bob, mfa_enabled: true }];
    const fetchMock = renderUsers({
      "GET /api/internal/users": () => json(200, { users }),
      [`DELETE /api/internal/users/${bobID}/mfa`]: () => {
        users = [{ ...ada, mfa_enabled: true }, { ...bob, mfa_enabled: false }];
        return json(200, users[1]);
      },
    });
    const detail = await manage(bob.email);
    fireEvent.click(within(detail).getByRole("button", { name: "Reset second factors" }));
    expect((await screen.findByRole("status")).textContent).toContain("second factors were removed");
    expect(await screen.findByText("No second factor")).toBeDefined();
    expect(fetchMock.mock.calls.filter((c) => c[0].method === "DELETE")).toHaveLength(1);
  });
});
describe("account removal", () => {
  const inactiveBob = { ...bob, active: false, deactivated_at: "2026-11-10T09:00:00Z" };
  const removedBob = {
    ...inactiveBob, email: `removed-${bobID}@removed.invalid`, display_name: "Removed user", has_password: false,
    removed_at: "2026-11-20T09:00:00Z",
  };

  it("removes a deactivated account after the address is typed", async () => {
    let users = [ada, inactiveBob];
    const fetchMock = renderUsers({
      "GET /api/internal/users": () => json(200, { users }),
      [`POST /api/internal/users/${bobID}/remove`]: () => {
        users = [ada, removedBob];
        return json(200, removedBob);
      },
    });
    const detail = await manage(bob.email);
    const form = within(detail).getByRole("form", { name: "Remove account" });
    const button = within(form).getByRole<HTMLButtonElement>("button", { name: "Remove account" });
    expect(button.disabled).toBe(true);
    fireEvent.change(within(form).getByLabelText(/to confirm$/), { target: { value: "BOB@example.test" } });
    expect(button.disabled).toBe(false);
    fireEvent.click(button);
    expect((await screen.findByRole("status")).textContent).toMatch(/^The account was removed/);
    expect(await bodiesOf(fetchMock, `POST /api/internal/users/${bobID}/remove`)).toEqual([{ confirm_email: "BOB@example.test" }]);
    expect(await screen.findByText("Removed")).toBeDefined();
  });

  it("offers no removal for active accounts", async () => {
    renderUsers({ "GET /api/internal/users": () => json(200, { users: [ada, bob] }) });
    const detail = await manage(bob.email);
    expect(within(detail).queryByRole("form", { name: "Remove account" })).toBeNull();
  });

  it("explains that owned engagements block the removal", async () => {
    renderUsers({
      "GET /api/internal/users": () => json(200, { users: [ada, inactiveBob] }),
      [`POST /api/internal/users/${bobID}/remove`]: () => problem(409, "owns_engagements"),
    });
    const detail = await manage(bob.email);
    const form = within(detail).getByRole("form", { name: "Remove account" });
    fireEvent.change(within(form).getByLabelText(/to confirm$/), { target: { value: "bob@example.test" } });
    fireEvent.click(within(form).getByRole("button", { name: "Remove account" }));
    expect((await screen.findByRole("alert")).textContent).toBe(
      "The account owns engagements. Make someone else their owner first.",
    );
  });

  it("shows removed accounts without controls", async () => {
    renderUsers({ "GET /api/internal/users": () => json(200, { users: [ada, removedBob] }) });
    fireEvent.click(await screen.findByRole("button", { name: `Manage ${removedBob.email}` }));
    const detail = await screen.findByRole("region", { name: "Removed user" });
    expect(within(detail).getByText(/was removed for good/)).toBeDefined();
    expect(within(detail).queryByRole("button", { name: "Reactivate" })).toBeNull();
  });
});