// End-to-end user administration and password changes against the
// real binary and MySQL.
import { expect, test } from "@playwright/test";
import { enrolKey, verifyWithKey } from "./keys";
import { admin, changePassword, createUser, portalNewcomer, signIn, signInInternal } from "./users";

const newPassword = "lantern spruce whistles 58";

test("admin creates a user, who must change the temporary password", async ({ page, browser }) => {
  await signInInternal(page, admin);
  await page.getByRole("link", { name: "Users" }).click();
  await expect(page.getByRole("heading", { name: "Users" })).toBeVisible();

  const email = `new-${String(Date.now())}@example.test`;
  await page.getByRole("button", { name: "New user" }).click();
  const form = page.getByRole("region", { name: "New user" });
  await form.getByLabel("E-mail address").fill(email);
  await form.getByLabel("Display name").fill("Nina New");
  await form.getByLabel("Role").selectOption("pentester");
  await form.getByLabel(/^Temporary password/).fill("temporary marble kite 31");
  await form.getByRole("button", { name: "Create user" }).click();
  await expect(page.getByRole("status")).toContainText(`${email} was created`);
  const row = page.getByRole("row").filter({ hasText: email });
  await expect(row).toContainText("Must change password");

  // The new user, in a separate browser, is confined to the password change.
  const userContext = await browser.newContext();
  const userPage = await userContext.newPage();
  await userPage.goto("/about");
  await signIn(userPage, { email, password: "temporary marble kite 31" });
  await expect(userPage.getByRole("heading", { name: "Choose a new password" })).toBeVisible();
  // A partial session counts as not signed in for every other route of its
  // role; routes of other roles do not exist for it.
  expect((await userPage.request.get("/api/internal/anything")).status()).toBe(401);
  expect((await userPage.request.get("/api/internal/users")).status()).toBe(404);
  expect((await userPage.request.get("/api/internal/session")).status()).toBe(200);

  // The policy is enforced by the server.
  await changePassword(userPage, "temporary marble kite 31", "password1234");
  await expect(userPage.getByRole("alert")).toHaveText("The new password is too common and easy to guess.");

  await changePassword(userPage, "temporary marble kite 31", newPassword);
  // Then the mandatory second factor; until it is set up, the session is
  // still confined.
  await expect(userPage.getByRole("heading", { name: "Set up two-step verification" })).toBeVisible();
  expect((await userPage.request.get("/api/internal/engagements")).status()).toBe(401);
  await enrolKey(userPage);
  await expect(userPage.getByRole("heading", { name: "About Pentmax" })).toBeVisible();
  await expect(userPage.getByRole("link", { name: "Users" })).toHaveCount(0);

  // The admin sees the change.
  await page.reload();
  await expect(page.getByRole("row").filter({ hasText: email })).not.toContainText("Must change password");
  await userContext.close();
});

test("deactivation ends the user's open session", async ({ page, browser }) => {
  await signInInternal(page, admin);
  const victim = await createUser(page, "pentester", "deact");

  const userContext = await browser.newContext();
  const userPage = await userContext.newPage();
  await userPage.goto("/");
  await signIn(userPage, victim);
  await changePassword(userPage, victim.password, newPassword);
  await enrolKey(userPage);
  await expect(userPage.getByRole("heading", { name: `Welcome, ${victim.name}` })).toBeVisible();

  await page.goto("/users");
  await page.getByRole("button", { name: `Manage ${victim.email}` }).click();
  await page.getByRole("region", { name: victim.name }).getByRole("button", { name: "Deactivate" }).click();
  await expect(page.getByRole("status")).toContainText("deactivated");

  // The next request of the open session fails; the page falls back to sign-in.
  await userPage.reload();
  await expect(userPage.getByRole("heading", { name: "Sign in to Pentmax" })).toBeVisible();
  await signIn(userPage, { email: victim.email, password: newPassword });
  await expect(userPage.getByRole("alert")).toHaveText("The e-mail address or password is incorrect.");
  await userContext.close();
});

test("own password change on the account page ends the other sessions", async ({ page, browser }) => {
  await signInInternal(page, admin);
  const user = await createUser(page, "pentester", "own");

  const first = await browser.newContext();
  const firstPage = await first.newPage();
  await firstPage.goto("/");
  await signIn(firstPage, user);
  await changePassword(firstPage, user.password, newPassword);
  const { key } = await enrolKey(firstPage);
  await expect(firstPage.getByRole("heading", { name: `Welcome, ${user.name}` })).toBeVisible();

  const second = await browser.newContext();
  const secondPage = await second.newPage();
  await secondPage.goto("/");
  await signIn(secondPage, { email: user.email, password: newPassword });
  await verifyWithKey(secondPage, key);
  await expect(secondPage.getByRole("heading", { name: `Welcome, ${user.name}` })).toBeVisible();

  await firstPage.getByRole("link", { name: user.name }).click();
  await expect(firstPage.getByRole("heading", { name: "Change your password" })).toBeVisible();
  await changePassword(firstPage, "wrong current password", "a completely different one 7");
  await expect(firstPage.getByRole("alert")).toHaveText("The current password is incorrect.");
  await changePassword(firstPage, newPassword, "a completely different one 7");
  await expect(firstPage.getByRole("status")).toContainText("signed out on all other devices");

  // This browser stays signed in (new token); the other one is signed out.
  await firstPage.reload();
  await expect(firstPage.getByRole("heading", { name: "Change your password" })).toBeVisible();
  await secondPage.reload();
  await expect(secondPage.getByRole("heading", { name: "Sign in to Pentmax" })).toBeVisible();
  await first.close();
  await second.close();
});

test("client changes the temporary password in the portal", async ({ browser }) => {
  const user = portalNewcomer;
  const ctx = await browser.newContext();
  const portal = await ctx.newPage();
  await portal.goto("/portal/");
  await signIn(portal, user);
  await expect(portal.getByRole("heading", { name: "Choose a new password" })).toBeVisible();
  await changePassword(portal, user.password, newPassword);
  await enrolKey(portal);
  await expect(portal.getByRole("heading", { name: `Welcome, ${user.name}` })).toBeVisible();

  await portal.getByRole("link", { name: user.name }).click();
  await changePassword(portal, newPassword, "a completely different one 7");
  await expect(portal.getByRole("status")).toContainText("signed out on all other devices");
  await ctx.close();
});

test("admins cannot create portal accounts", async ({ page }) => {
  await signInInternal(page, admin);
  const res = await page.request.post("/api/internal/users", {
    data: { email: `portal-${String(Date.now())}@example.test`, display_name: "P", role: "client", password: "temporary marble kite 31" },
  });
  expect(res.status()).toBe(400);
  await page.goto("/users");
  await page.getByRole("button", { name: "New user" }).click();
  await expect(page.getByRole("region", { name: "New user" }).getByRole("option")).toHaveText(["Admin", "Pentester"]);
});

test("re-authentication needs the password and a second factor", async ({ page }) => {
  await signInInternal(page, admin);
  const totp = { method: "totp", code: "000000" };
  const wrong = await page.request.post("/api/internal/session/reauthenticate", { data: { password: "not my password", mfa: totp } });
  expect(wrong.status()).toBe(403);
  expect(((await wrong.json()) as { code?: string }).code).toBe("invalid_password");
  // The password alone, or with a recovery code, is not enough.
  const passwordOnly = await page.request.post("/api/internal/session/reauthenticate", { data: { password: admin.password } });
  expect(passwordOnly.status()).toBe(400);
  const recovery = await page.request.post("/api/internal/session/reauthenticate", {
    data: { password: admin.password, mfa: { method: "recovery_code", code: "AAAA-AAAA-AAAA-AAAA" } },
  });
  expect(recovery.status()).toBe(400);
});

test("admins cannot deactivate themselves", async ({ page }) => {
  await signInInternal(page, admin);
  await page.goto("/users");
  await page.getByRole("button", { name: `Manage ${admin.email}` }).click();
  const detail = page.getByRole("region", { name: admin.name });
  await expect(detail.getByRole("button", { name: "Deactivate" })).toHaveCount(0);
  const session = (await (await page.request.get("/api/internal/session")).json()) as { user: { id: string } };
  const res = await page.request.post(`/api/internal/users/${session.user.id}/deactivate`);
  expect(res.status()).toBe(403);
  expect(((await res.json()) as { code?: string }).code).toBe("self");
});
