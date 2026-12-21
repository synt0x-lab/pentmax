// End-to-end second factors against the real binary and
// MySQL: a new user sets up an authenticator app after the password change,
// signs in with a recovery code (once), and an admin's reset sends the user
// back to the set-up.
import { expect, test } from "@playwright/test";
import { totp } from "./totp";
import { admin, changePassword, createUser, signIn, signInInternal } from "./users";

const newPassword = "lantern spruce whistles 58";

test("a new user sets up an authenticator app and uses a recovery code once", async ({ page, browser }) => {
  await signInInternal(page, admin);
  const user = await createUser(page, "pentester", "totp");

  const ctx = await browser.newContext();
  const userPage = await ctx.newPage();
  await userPage.goto("/");
  await signIn(userPage, user);
  await changePassword(userPage, user.password, newPassword);

  await expect(userPage.getByRole("heading", { name: "Set up two-step verification" })).toBeVisible();
  await userPage.getByRole("button", { name: "Set up an authenticator app" }).click();
  await expect(userPage.getByRole("img", { name: "QR code for the authenticator app" })).toBeVisible();
  const secret = (await userPage.getByLabel("Setup key").textContent()) ?? "";
  await userPage.getByLabel("Code from the app").fill("000000");
  await userPage.getByRole("button", { name: "Confirm" }).click();
  await expect(userPage.getByRole("alert")).toContainText("The code is incorrect");
  await userPage.getByLabel("Code from the app").fill(totp(secret));
  await userPage.getByRole("button", { name: "Confirm" }).click();
  const items = userPage.getByRole("region", { name: "Recovery codes" }).getByRole("listitem");
  await expect(items).toHaveCount(10);
  const codes = await items.allTextContents();
  await userPage.getByRole("button", { name: "I have saved my recovery codes" }).click();
  await expect(userPage.getByRole("heading", { name: `Welcome, ${user.name}` })).toBeVisible();

  // A recovery code signs in once.
  const recoveryCode = codes[0] ?? "";
  for (const attempt of [1, 2]) {
    await userPage.getByRole("button", { name: "Sign out" }).click();
    await signIn(userPage, { email: user.email, password: newPassword });
    await expect(userPage.getByRole("heading", { name: "Two-step verification" })).toBeVisible();
    // The pending second factor opens nothing else.
    expect((await userPage.request.get("/api/internal/engagements")).status()).toBe(401);
    await userPage.getByRole("button", { name: "Use a recovery code" }).click();
    await userPage.getByLabel("Recovery code").fill(recoveryCode);
    await userPage.getByRole("button", { name: "Verify" }).click();
    if (attempt === 1) {
      await expect(userPage.getByRole("heading", { name: `Welcome, ${user.name}` })).toBeVisible();
    } else {
      await expect(userPage.getByRole("alert")).toHaveText("The recovery code is incorrect or was already used.");
    }
  }

  // An admin resets the factors: the user's session ends, the next sign-in
  // asks for a new set-up.
  await page.goto("/users");
  await page.getByRole("button", { name: `Manage ${user.email}` }).click();
  await page.getByRole("region", { name: user.name }).getByRole("button", { name: "Reset second factors" }).click();
  await expect(page.getByRole("status")).toContainText("second factors were removed");
  await userPage.reload();
  await expect(userPage.getByRole("heading", { name: "Sign in to Pentmax" })).toBeVisible();
  await signIn(userPage, { email: user.email, password: newPassword });
  await expect(userPage.getByRole("heading", { name: "Set up two-step verification" })).toBeVisible();
  await ctx.close();
});

test("the account page lists the own factors", async ({ page }) => {
  await signInInternal(page, admin);
  await page.getByRole("link", { name: admin.name }).click();
  const settings = page.getByRole("region", { name: "Two-step verification" });
  await expect(settings.getByText("Worker key 1", { exact: true })).toBeVisible();
  await expect(settings.getByText("10 unused recovery codes.")).toBeVisible();
  // The authenticator app was never set up for this account.
  await expect(settings.getByText("Not set up.")).toBeVisible();
});
