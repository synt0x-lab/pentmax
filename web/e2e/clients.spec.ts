// End-to-end client and contact administration and client
// visibility against the real binary and MySQL.
import { expect, test } from "@playwright/test";
import { admin, client, pentester, secondFactor, signIn, signInInternal } from "./users";

test("admin manages a client and its contacts", async ({ page }) => {
  await signInInternal(page, admin);
  await page.getByRole("link", { name: "Clients" }).click();
  await expect(page.getByRole("heading", { name: "Clients" })).toBeVisible();

  const name = `ACME ${String(Date.now())}`;
  const mail = `lajos-${String(Date.now())}@acme.test`;
  await page.getByRole("button", { name: "New client" }).click();
  const form = page.getByRole("region", { name: "New client" });
  await form.getByLabel("Name").fill(name);
  await form.getByLabel("Notes").fill("First line\nSecond line");
  await form.getByRole("button", { name: "Create client" }).click();
  await expect(page.getByRole("status")).toHaveText(`${name} was created.`);

  const detail = page.getByRole("region", { name });
  await expect(detail.getByLabel("Notes")).toHaveValue("First line\nSecond line");

  // Two contacts with the same name; the second may not reuse the address.
  for (const email of [mail, mail.toUpperCase()]) {
    await detail.getByRole("button", { name: "Add contact" }).click();
    const contact = detail.getByRole("form", { name: "New contact" });
    await contact.getByLabel("Name").fill("Kovács Lajos");
    await contact.getByLabel(/^E-mail address/).fill(email);
    await contact.getByRole("button", { name: "Add contact" }).click();
  }
  await expect(page.getByRole("alert")).toHaveText("This e-mail address already belongs to another contact.");
  const second = detail.getByRole("form", { name: "New contact" });
  await second.getByLabel(/^E-mail address/).fill("");
  await second.getByRole("button", { name: "Add contact" }).click();
  await expect(page.getByRole("status")).toHaveText("Kovács Lajos was added.");
  await expect(detail.getByRole("listitem")).toHaveCount(2);
  await expect(detail.getByText(mail)).toBeVisible(); // stored in lower case

  await page.getByRole("button", { name: "Close" }).click();
  await expect(page.getByRole("row").filter({ hasText: name })).toContainText("2");

  await page.getByRole("button", { name: `Open ${name}` }).click();
  await detail.getByRole("button", { name: "Delete client" }).click();
  await detail.getByRole("button", { name: "Yes, delete" }).click();
  await expect(page.getByRole("status")).toHaveText(`${name} was deleted.`);
  await expect(page.getByRole("row").filter({ hasText: name })).toHaveCount(0);
});

test("a concurrent change is not overwritten", async ({ page }) => {
  await signInInternal(page, admin);
  const created = await page.request.post("/api/internal/clients", { data: { name: `Race ${String(Date.now())}` } });
  expect(created.status()).toBe(201);
  const c = (await created.json()) as { id: string; name: string };
  expect(created.headers()["etag"]).toBe('"1"');

  await page.goto("/clients");
  await page.getByRole("button", { name: `Open ${c.name}` }).click();
  const detail = page.getByRole("region", { name: c.name });
  await expect(detail.getByLabel("Notes")).toHaveValue("");

  // Someone else saves first.
  const other = await page.request.put(`/api/internal/clients/${c.id}`, {
    data: { name: c.name, notes: "Saved elsewhere" },
    headers: { "If-Match": '"1"' },
  });
  expect(other.status()).toBe(200);

  await detail.getByLabel("Notes").fill("Mine");
  await detail.getByRole("button", { name: "Save client" }).click();
  await expect(page.getByRole("alert")).toContainText("Someone else changed this in the meantime");
  await expect(detail.getByLabel("Notes")).toHaveValue("Saved elsewhere");

  // Without If-Match the server refuses outright.
  const blind = await page.request.delete(`/api/internal/clients/${c.id}`);
  expect(blind.status()).toBe(428);
});

test("pentesters do not see foreign clients; portal users see none", async ({ page, browser }) => {
  // A client without an engagement of the pentester does not exist for
  // them; the engagements spec covers the visible case.
  const adminCtx = await browser.newContext();
  const adminPage = await adminCtx.newPage();
  await signInInternal(adminPage, admin);
  const created = await adminPage.request.post("/api/internal/clients", { data: { name: `Hidden ${String(Date.now())}` } });
  expect(created.status()).toBe(201);
  const hidden = (await created.json()) as { id: string; name: string };
  await adminCtx.close();

  await signInInternal(page, pentester);
  await page.getByRole("link", { name: "Clients" }).click();
  await expect(page.getByRole("heading", { name: "Clients" })).toBeVisible();
  await expect(page.getByRole("button", { name: "New client" })).toHaveCount(0);
  await expect(page.getByRole("row").filter({ hasText: hidden.name })).toHaveCount(0);
  expect((await page.request.get(`/api/internal/clients/${hidden.id}`)).status()).toBe(404);
  expect((await page.request.post("/api/internal/clients", { data: { name: "x" } })).status()).toBe(404);

  // The seeded portal user belongs to a client through its contact and can
  // sign in to the portal; the internal client routes do not exist for it
  // (404, as in the authorization matrix).
  const ctx = await browser.newContext();
  const portal = await ctx.newPage();
  await portal.goto("/portal/");
  await signIn(portal, client);
  await secondFactor(portal, client);
  expect((await portal.request.get("/api/internal/clients")).status()).toBe(404);
  await ctx.close();
});
