// Test accounts created by scripts/e2eserver (keep in sync with testUsers
// there). Test-only credentials for a throw-away database.
import { expect, type Page } from "@playwright/test";
import { seededKey, verifyWithKey } from "./keys";

export const admin = { email: "ada.admin@example.test", password: "violet otter balances 42 teacups", name: "Ada Admin" };
export const pentester = { email: "pete.pentester@example.test", password: "copper heron sings 9 old tunes", name: "Pete Pentester" };
// Portal accounts (portalUsers there): linked to a client through a contact
// by a fixture, because admins cannot create them.
export const client = { email: "carol.client@example.test", password: "amber falcon reads 7 quiet maps", name: "Carol Client" };
/** Has a temporary password; only the portal password-change test uses it. */
export const portalNewcomer = { email: "paula.portal@example.test", password: "temporary marble kite 31", name: "Paula Portal" };

export async function signIn(page: Page, user: { email: string; password: string }) {
  await page.getByLabel("E-mail address").fill(user.email);
  await page.getByLabel("Password").fill(user.password);
  await page.getByRole("button", { name: "Sign in" }).click();
}

interface TestUser {
  email: string;
  password: string;
  name: string;
}

let seq = 0;

/**
 * Creates a fresh account through the admin API of an admin page (its
 * session must be recent, i.e. signed in within the last 5 minutes). Tests
 * that change passwords or deactivate accounts use their own users so that
 * the parallel tests do not interfere.
 */
export async function createUser(adminPage: Page, role: "admin" | "pentester", label: string): Promise<TestUser> {
  seq += 1;
  const tag = `${label}-${String(Date.now())}-${String(seq)}`;
  const user = { email: `${tag}@example.test`, password: "temporary marble kite 31", name: `User ${tag}` };
  const res = await adminPage.request.post("/api/internal/users", {
    data: { email: user.email, display_name: user.name, role, password: user.password },
  });
  expect(res.status()).toBe(201);
  return user;
}

export async function changePassword(page: Page, current: string, next: string) {
  await page.getByLabel("Current password").fill(current);
  await page.getByLabel("New password", { exact: true }).fill(next);
  await page.getByLabel("Repeat new password").fill(next);
  await page.getByRole("button", { name: "Change password" }).click();
}

/** Completes the sign-in of a seeded account with this worker's security key. */
export async function secondFactor(page: Page, user: { email: string; name: string }) {
  await verifyWithKey(page, seededKey(user.email));
  await expect(page.getByRole("heading", { name: `Welcome, ${user.name}` })).toBeVisible();
}

/** Signs a seeded internal account in, with its second factor. */
export async function signInInternal(page: Page, user: { email: string; password: string; name: string }) {
  await page.goto("/");
  await expect(page.getByRole("heading", { name: "Sign in to Pentmax" })).toBeVisible();
  await signIn(page, user);
  await secondFactor(page, user);
}
