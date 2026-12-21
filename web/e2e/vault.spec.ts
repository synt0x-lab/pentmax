// End-to-end credential vault against the real binary and
// MySQL: the client's portal user gives a credential, the tester reveals it
// (after a re-authentication when the sign-in is not recent), and cancelling
// the engagement shreds the secret while its description stays.
import { expect, test } from "@playwright/test";
import { reauthenticateWithKey, seededKey } from "./keys";
import { totp } from "./totp";
import { admin, signInInternal } from "./users";
import { showTab } from "./tabs";

const password = "quartz badger hums 23 sonnets";

test("a credential goes from the client to the tester and is shredded at the end", async ({ page, browser }) => {
  await signInInternal(page, admin);
  const stamp = String(Date.now());
  const secret = `Vault-${stamp}-s3cret!`;

  // A client with a contact and an engagement in scoping.
  const created = await page.request.post("/api/internal/clients", { data: { name: `Vault Co ${stamp}` } });
  expect(created.status()).toBe(201);
  const client = (await created.json()) as { id: string };
  const contact = await page.request.post(`/api/internal/clients/${client.id}/contacts`, {
    data: { name: "Val Client", email: `val-${stamp}@vault-co.test` },
  });
  expect(contact.status()).toBe(201);
  const kid = ((await contact.json()) as { id: string }).id;
  const session = (await (await page.request.get("/api/internal/session")).json()) as { user: { id: string } };
  const name = `Vault ${stamp}`;
  const engagement = await page.request.post("/api/internal/engagements", {
    data: { client_id: client.id, name, owner_id: session.user.id },
  });
  expect(engagement.status()).toBe(201);
  const eid = ((await engagement.json()) as { id: string }).id;
  const scoping = await page.request.post(`/api/internal/engagements/${eid}/transitions`, {
    data: { to: "scoping" },
    headers: { "If-Match": '"1"' },
  });
  expect(scoping.status(), await scoping.text()).toBe(200);

  // The contact gets portal access and gives a credential.
  const invitation = await page.request.post(`/api/internal/clients/${client.id}/contacts/${kid}/invitation`);
  expect(invitation.status(), await invitation.text()).toBe(201);
  const token = ((await invitation.json()) as { token: string }).token;
  const ctx = await browser.newContext();
  const portal = await ctx.newPage();
  await portal.goto(`/portal/invite#${token}`);
  await portal.getByLabel(/^Password/).fill(password);
  await portal.getByLabel("Repeat password").fill(password);
  await portal.getByRole("button", { name: "Create account" }).click();
  await portal.getByRole("button", { name: "Set up an authenticator app" }).click();
  const setupKey = (await portal.getByLabel("Setup key").textContent()) ?? "";
  await portal.getByLabel("Code from the app").fill(totp(setupKey));
  await portal.getByRole("button", { name: "Confirm" }).click();
  await portal.getByRole("button", { name: "I have saved my recovery codes" }).click();

  await portal.getByRole("link", { name }).click();
  const portalVault = portal.getByRole("region", { name: "Test credentials" });
  await portalVault.getByRole("button", { name: "Give a credential" }).click();
  const form = portalVault.getByRole("form", { name: "New credential" });
  await form.getByLabel("Name", { exact: true }).fill("Staging admin");
  await form.getByLabel("Username").fill("admin@staging");
  await form.getByLabel("Where it is used").fill(`https://staging-${stamp}.example.test/`);
  await form.getByLabel("Secret").fill(secret);
  await form.getByRole("button", { name: "Store credential" }).click();
  await expect(portal.getByRole("status")).toHaveText("The credential was stored for the testing team.");
  await expect(portalVault.getByText("Staging admin")).toBeVisible();
  // Write-only for the client: the secret is not shown again.
  await expect(portal.getByText(secret)).toHaveCount(0);
  await expect(portalVault.getByRole("button", { name: /Reveal/ })).toHaveCount(0);

  // The tester reveals it; the re-authentication may be asked for.
  await page.getByRole("link", { name: "Engagements" }).click();
  await page.getByRole("button", { name: `Open ${name}` }).click();
  const detail = page.getByRole("region", { name });
  const vault = detail.getByRole("region", { name: "Credentials" });
  await showTab(page, "Vault");
  await expect(vault.getByText(/given by the client/)).toBeVisible();
  await vault.getByRole("button", { name: "Reveal Staging admin" }).click();
  const dialog = page.getByRole("dialog", { name: "Confirm it is you" });
  const revealed = vault.getByRole("region", { name: "Revealed secret" });
  await expect(dialog.or(revealed)).toBeVisible();
  if (await dialog.isVisible()) {
    await reauthenticateWithKey(page, admin.password, seededKey(admin.email));
  }
  await expect(revealed).toBeVisible();
  await expect(revealed.getByText(secret)).toHaveCount(0); // masked
  await revealed.getByRole("button", { name: "Show" }).click();
  await expect(revealed.getByText(secret)).toBeVisible();
  await revealed.getByRole("button", { name: "Hide" }).click();
  await expect(revealed).toBeHidden();
  await expect(vault.getByText(/last revealed by Ada Admin/)).toBeVisible();

  // Cancelling the engagement shreds the secret; the description stays.
  const current = (await (await page.request.get(`/api/internal/engagements/${eid}`)).json()) as { version: number };
  const cancel = await page.request.post(`/api/internal/engagements/${eid}/transitions`, {
    data: { to: "cancelled" },
    headers: { "If-Match": `"${String(current.version)}"` },
  });
  expect(cancel.status(), await cancel.text()).toBe(200);
  await page.reload();
  await page.getByRole("button", { name: `Open ${name}` }).click();
  await showTab(page, "Vault");
  await expect(vault.getByText(/Secret deleted when the engagement ended/)).toBeVisible();
  await expect(vault.getByRole("button", { name: "Reveal Staging admin" })).toHaveCount(0);
  const list = (await (await page.request.get(`/api/internal/engagements/${eid}/vault`)).json()) as {
    entries: { id: string }[];
  };
  const entry = list.entries[0];
  expect(entry).toBeDefined();
  const after = await page.request.post(`/api/internal/engagements/${eid}/vault/${entry?.id ?? ""}/reveal`);
  expect(after.status()).toBe(409);

  await portal.reload();
  await expect(portal.getByRole("region", { name: "Test credentials" }).getByText(/Secret deleted when the engagement ended/)).toBeVisible();
  await ctx.close();
});
