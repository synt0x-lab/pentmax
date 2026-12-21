// Setup project (playwright.config.ts): every seeded account sets up its
// first factor through the real set-up page, then registers one security key
// per worker on its account page. The keys go to keysFile for the tests.
import { mkdirSync, writeFileSync } from "node:fs";
import path from "node:path";
import { expect, test as setup } from "@playwright/test";
import { credentialsOf, enrolKey, keysFile, keysPerUser, newAuthenticator, type VirtualCredential } from "./keys";
import { admin, client, pentester, signIn } from "./users";

setup("seeded accounts register their security keys", async ({ browser }) => {
  const keys: Record<string, VirtualCredential[]> = {};
  for (const [user, home] of [
    [admin, "/"],
    [pentester, "/"],
    [client, "/portal/"],
  ] as const) {
    const ctx = await browser.newContext();
    const page = await ctx.newPage();
    await page.goto(home);
    await signIn(page, user);
    const { key } = await enrolKey(page, "Worker key 1");
    await expect(page.getByRole("heading", { name: `Welcome, ${user.name}` })).toBeVisible();
    const list = [key];

    // The first factor completed the sign-in just now: no re-authentication.
    await page.getByRole("link", { name: user.name }).click();
    const settings = page.getByRole("region", { name: "Two-step verification" });
    for (let i = 2; i <= keysPerUser; i++) {
      await newAuthenticator(page);
      await settings.getByLabel("Name of the security key").fill(`Worker key ${String(i)}`);
      await settings.getByRole("button", { name: "Register a security key" }).click();
      await expect(settings.getByRole("status")).toHaveText("The security key was registered.");
      await expect(settings.getByText(`Worker key ${String(i)}`, { exact: true })).toBeVisible();
      const [cred] = await credentialsOf(page);
      if (cred === undefined) {
        throw new Error("the authenticator holds no credential");
      }
      list.push(cred);
    }
    keys[user.email] = list;
    await ctx.close();
  }
  mkdirSync(path.dirname(keysFile), { recursive: true });
  writeFileSync(keysFile, JSON.stringify(keys), { mode: 0o600 });
});
