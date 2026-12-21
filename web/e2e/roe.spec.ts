// End-to-end rules of engagement against the real binary
// and MySQL: the team records an authorization with a document, a testing
// window and an emergency contact; a foreign engagement's records do not
// exist for others.
import { expect, test, type Page } from "@playwright/test";
import { admin, pentester, signInInternal } from "./users";
import { showTab } from "./tabs";

async function setup(adminPage: Page, ownerEmail: string, stamp: string): Promise<{ id: string; name: string }> {
  const users = (await (await adminPage.request.get("/api/internal/users")).json()) as {
    users: { id: string; email: string }[];
  };
  const owner = users.users.find((u) => u.email === ownerEmail)?.id ?? "";
  const c = await adminPage.request.post("/api/internal/clients", { data: { name: `RoE client ${stamp}` } });
  expect(c.status()).toBe(201);
  const clientId = ((await c.json()) as { id: string }).id;
  const g = await adminPage.request.post("/api/internal/engagements", {
    data: { client_id: clientId, name: `RoE ${stamp}`, owner_id: owner },
  });
  expect(g.status()).toBe(201);
  return (await g.json()) as { id: string; name: string };
}

test("the team records the rules of engagement", async ({ page, browser }) => {
  const stamp = `${String(Date.now())}-a`;
  const adminCtx = await browser.newContext();
  const adminPage = await adminCtx.newPage();
  await signInInternal(adminPage, admin);
  const g = await setup(adminPage, pentester.email, stamp);
  await adminCtx.close();

  await signInInternal(page, pentester);
  await page.getByRole("link", { name: "Engagements" }).click();
  await page.getByRole("button", { name: `Open ${g.name}` }).click();
  const detail = page.getByRole("region", { name: g.name });
  const rules = detail.getByRole("region", { name: "Rules of engagement" });
  await showTab(page, "Rules of engagement");
  await expect(rules).toContainText("No authorization recorded yet.");

  // A verbal authorization, then its confirming e-mail as a document.
  const auths = rules.getByRole("region", { name: "Authorizations" });
  await auths.getByRole("button", { name: "Record authorization" }).click();
  const form = auths.getByRole("form", { name: "New authorization" });
  await form.getByLabel("Type").selectOption("verbal");
  await form.getByLabel(/Granted by/).fill("Jane Doe, CISO");
  await form.getByLabel(/Granted at/).fill("2026-11-10T09:30");
  await form.getByLabel(/What was agreed/).fill("Phone call: all of *.example.com");
  await form.getByRole("button", { name: "Record" }).click();
  await expect(auths.getByRole("status")).toHaveText("The authorization was recorded.");
  const label = "Verbal agreement from Jane Doe, CISO";
  const card = auths.getByRole("listitem", { name: label });
  await expect(card).toContainText("Phone call: all of *.example.com");

  const content = Buffer.from("From: jane@example.test\r\n\r\nGo ahead.\r\n");
  await card.getByLabel(`Attach document to ${label}`).setInputFiles({ name: "confirmation.eml", mimeType: "message/rfc822", buffer: content });
  await expect(auths.getByRole("status")).toHaveText("confirmation.eml was attached.");
  const link = card.getByRole("link", { name: "confirmation.eml" });
  const href = (await link.getAttribute("href")) ?? "";
  const res = await page.request.get(href);
  expect(res.status()).toBe(200);
  expect(Buffer.compare(await res.body(), content)).toBe(0);
  expect(res.headers()["content-disposition"]).toContain("attachment;");

  // The document is not one of the engagement's general files.
  await showTab(page, "Files");
  await expect(detail.getByRole("region", { name: "Files" })).toContainText("No files yet.");
  await showTab(page, "Rules of engagement");

  // A testing window and an emergency contact.
  const windows = rules.getByRole("region", { name: "Testing windows" });
  await windows.getByRole("button", { name: "Add testing window" }).click();
  const wf = windows.getByRole("form", { name: "New testing window" });
  await wf.getByLabel(/From/).fill("2026-12-01T08:00");
  await wf.getByLabel(/Until/).fill("2026-12-01T18:00");
  await wf.getByLabel("Notes").fill("office hours only");
  await wf.getByRole("button", { name: "Add" }).click();
  await expect(windows.getByRole("status")).toHaveText("The testing window was added.");
  await expect(windows.getByRole("table")).toContainText("office hours only");

  const contacts = rules.getByRole("region", { name: "Emergency contacts" });
  await contacts.getByRole("button", { name: "Add emergency contact" }).click();
  const cf = contacts.getByRole("form", { name: "New emergency contact" });
  await cf.getByLabel("Name").fill("Sam Soc");
  await cf.getByRole("button", { name: "Add" }).click();
  await expect(contacts.getByRole("alert")).toHaveText("An emergency contact needs a phone number or an e-mail address.");
  await cf.getByLabel("Phone").fill("+36 1 555 0100");
  await cf.getByRole("button", { name: "Add" }).click();
  await expect(contacts.getByRole("status")).toHaveText("The emergency contact was added.");
  await expect(contacts.getByRole("link", { name: "+36 1 555 0100" })).toBeVisible();

  // Deleting the authorization takes its document.
  await card.getByRole("button", { name: `Delete ${label}` }).click();
  await auths.getByRole("group", { name: `Delete ${label}?` }).getByRole("button", { name: "Yes, delete" }).click();
  await expect(auths.getByRole("status")).toHaveText("The authorization and its documents were deleted.");
  await expect(auths).toContainText("No authorization recorded yet.");
  expect((await page.request.get(href)).status()).toBe(404);
});

test("the rules of a foreign engagement do not exist", async ({ page, browser }) => {
  const stamp = `${String(Date.now())}-b`;
  const adminCtx = await browser.newContext();
  const adminPage = await adminCtx.newPage();
  await signInInternal(adminPage, admin);
  const g = await setup(adminPage, admin.email, stamp);
  const a = await adminPage.request.post(`/api/internal/engagements/${g.id}/authorizations`, {
    data: { type: "email", granted_by: "John Roe", granted_at: "2026-11-01T10:00:00Z" },
  });
  expect(a.status()).toBe(201);
  const auth = (await a.json()) as { id: string };
  const doc = await adminPage.request.post(`/api/internal/engagements/${g.id}/authorizations/${auth.id}/documents?filename=sow.pdf`, {
    headers: { "Content-Type": "application/octet-stream" },
    data: Buffer.from("confidential"),
  });
  expect(doc.status()).toBe(201);
  const file = (await doc.json()) as { id: string };
  await adminCtx.close();

  await signInInternal(page, pentester);
  const missing = "01900000-0000-7000-8000-000000000000";
  for (const eid of [g.id, missing]) {
    const base = `/api/internal/engagements/${eid}`;
    for (const list of ["authorizations", "testing-windows", "emergency-contacts"]) {
      expect((await page.request.get(`${base}/${list}`)).status(), list).toBe(404);
    }
    expect((await page.request.get(`${base}/authorizations/${auth.id}/documents/${file.id}/content`)).status()).toBe(404);
    const post = await page.request.post(`${base}/emergency-contacts`, { data: { name: "X", phone: "1" } });
    expect(post.status()).toBe(404);
  }
});
