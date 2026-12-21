// End-to-end portal access against the real
// binary and MySQL: an admin invites a contact, the contact accepts the link
// in another browser, sets up an authenticator app and sees the own
// organization's engagements; revoking the access ends the session and lets
// the contact and its client be deleted.
import { expect, test } from "@playwright/test";
import { totp } from "./totp";
import { admin, signInInternal } from "./users";

const password = "harbor quilt measures 64 tides";

test("a contact is invited, signs up, sees the own engagements and loses access", async ({ page, browser }) => {
  await signInInternal(page, admin);
  const stamp = String(Date.now());
  const clientName = `Portal Co ${stamp}`;
  const email = `petra-${stamp}@portal-co.test`;

  // A client with a contact and an engagement that the portal shows.
  const created = await page.request.post("/api/internal/clients", { data: { name: clientName } });
  expect(created.status()).toBe(201);
  const client = (await created.json()) as { id: string };
  const contact = await page.request.post(`/api/internal/clients/${client.id}/contacts`, {
    data: { name: "Petra Portal", email },
  });
  expect(contact.status()).toBe(201);
  const session = (await (await page.request.get("/api/internal/session")).json()) as { user: { id: string } };
  const engagement = await page.request.post("/api/internal/engagements", {
    data: { client_id: client.id, name: `Web ${stamp}`, owner_id: session.user.id },
  });
  expect(engagement.status()).toBe(201);
  const eid = ((await engagement.json()) as { id: string }).id;
  const scoping = await page.request.post(`/api/internal/engagements/${eid}/transitions`, {
    data: { to: "scoping" },
    headers: { "If-Match": '"1"' },
  });
  expect(scoping.status(), await scoping.text()).toBe(200);

  // The admin invites the contact; the link is shown once.
  await page.goto("/clients");
  await page.getByRole("button", { name: `Open ${clientName}` }).click();
  const detail = page.getByRole("region", { name: clientName });
  await detail.getByRole("button", { name: "Invite Petra Portal" }).click();
  const box = page.getByRole("region", { name: "Invitation link" });
  const link = await box.getByLabel("Invitation link").inputValue();
  expect(link).toMatch(/\/portal\/invite#[A-Za-z0-9_-]{43}$/);
  await expect(detail.getByText(/^Invited until/)).toBeVisible();

  // The contact accepts it in another browser.
  const ctx = await browser.newContext();
  const portal = await ctx.newPage();
  await portal.goto(link);
  await expect(portal.getByRole("heading", { name: "Set up your portal account" })).toBeVisible();
  await expect(portal.getByText(email)).toBeVisible();
  expect(portal.url()).not.toContain("#");
  await portal.getByLabel(/^Password/).fill(password);
  await portal.getByLabel("Repeat password").fill(password);
  await portal.getByRole("button", { name: "Create account" }).click();

  await expect(portal.getByRole("heading", { name: "Set up two-step verification" })).toBeVisible();
  await portal.getByRole("button", { name: "Set up an authenticator app" }).click();
  const secret = (await portal.getByLabel("Setup key").textContent()) ?? "";
  await portal.getByLabel("Code from the app").fill(totp(secret));
  await portal.getByRole("button", { name: "Confirm" }).click();
  await portal.getByRole("button", { name: "I have saved my recovery codes" }).click();
  await expect(portal.getByRole("heading", { name: "Welcome, Petra Portal" })).toBeVisible();
  await portal.getByRole("link", { name: `Web ${stamp}` }).click();
  await expect(portal.getByText(/^Scoping since/)).toBeVisible();

  // The link worked once.
  const again = await ctx.newPage();
  await again.goto(link);
  await expect(again.getByText(/This invitation link cannot be used/)).toBeVisible();
  await again.close();

  // Revoking the access ends the portal session and frees contact and client.
  await page.reload();
  await page.getByRole("button", { name: `Open ${clientName}` }).click();
  await expect(detail.getByText("Portal access", { exact: true })).toBeVisible();
  await detail.getByRole("button", { name: "Revoke portal access" }).click();
  await detail.getByRole("button", { name: "Yes, revoke" }).click();
  await expect(page.getByRole("status")).toContainText("was revoked");
  await portal.reload();
  await expect(portal.getByRole("heading", { name: "Sign in to the client portal" })).toBeVisible();

  await detail.getByRole("button", { name: "Delete", exact: true }).click();
  await detail.getByRole("button", { name: "Yes, delete" }).click();
  await expect(page.getByRole("status")).toHaveText("Petra Portal was deleted.");
  // The removed portal account keeps no trace of the address.
  await page.goto("/users");
  await expect(page.getByRole("cell", { name: email })).toHaveCount(0);
  await ctx.close();
});
