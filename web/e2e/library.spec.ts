// End-to-end finding library against the real
// binary and MySQL, with report locales en and de (scripts/e2eserver): a
// pentester writes a template with a script payload, copies it into a German
// engagement (fallback to English, flagged), edits the template afterwards
// (the finding stays as copied), and saves a finding as a template after the
// client-data warning. Only admins delete templates.
import { expect, test } from "@playwright/test";
import { admin, pentester, signInInternal } from "./users";
import { showTab } from "./tabs";

const payload = '<img src=x onerror="window.__xss=1">';

test("templates are copied into findings, flagged when untranslated, and never change them", async ({ page, browser }) => {
  const stamp = String(Date.now());
  const adminCtx = await browser.newContext();
  const adminPage = await adminCtx.newPage();
  await signInInternal(adminPage, admin);
  const users = (await (await adminPage.request.get("/api/internal/users")).json()) as {
    users: { id: string; email: string }[];
  };
  const owner = users.users.find((u) => u.email === pentester.email)?.id ?? "";
  const c = await adminPage.request.post("/api/internal/clients", { data: { name: `Library client ${stamp}` } });
  expect(c.status()).toBe(201);
  const created = await adminPage.request.post("/api/internal/engagements", {
    data: { client_id: ((await c.json()) as { id: string }).id, name: `Library ${stamp}`, owner_id: owner, report_locale: "de" },
  });
  expect(created.status()).toBe(201);
  const g = (await created.json()) as { id: string; name: string };

  const dialogs: string[] = [];
  page.on("dialog", (d) => {
    dialogs.push(d.message());
    void d.dismiss();
  });

  // A pentester writes a template in English.
  await signInInternal(page, pentester);
  await page.getByRole("link", { name: "Library" }).click();
  const library = page.getByRole("region", { name: "Finding library" });
  await library.getByRole("button", { name: "New template" }).click();
  const form = library.getByRole("form", { name: "New template" });
  const title = `Open redirect ${stamp} ${payload}`;
  await form.getByRole("radio", { name: "No CVSS score" }).check();
  await form.getByLabel("Severity").selectOption("medium");
  await form.getByLabel("Title").fill(title);
  await form.getByLabel("Search the CWE List").fill("open redirect");
  await form.getByRole("button", { name: /^CWE-601 / }).click();
  await form.getByRole("textbox", { name: "Description" }).fill(`The parameter accepts any URL. ${payload}`);
  await form.getByRole("button", { name: "Add template" }).click();
  await expect(library.getByRole("status")).toHaveText(`The template “${title}” was added.`);
  const article = library.getByRole("article", { name: title });
  await expect(article.getByLabel("Description")).toContainText(payload);
  await expect(article.getByRole("region", { name: "Severity and CWE" })).toContainText("CWE-601 URL Redirection");
  await expect(article.locator("img, script")).toHaveCount(0);
  // German is configured but not yet translated; pentesters cannot delete.
  await expect(article.getByRole("button", { name: "German (de)" })).toBeVisible();
  await expect(article.getByRole("button", { name: "Delete template" })).toHaveCount(0);

  // Copied into the German engagement: English text, flagged.
  await page.getByRole("link", { name: "Engagements" }).click();
  await page.getByRole("button", { name: `Open ${g.name}` }).click();
  const findings = page.getByRole("region", { name: g.name }).getByRole("region", { name: "Findings" });
  await showTab(page, "Findings");
  await findings.getByRole("button", { name: "Add from library" }).click();
  await findings.getByRole("button", { name: `Use template “${title}”` }).click();
  await expect(findings.getByRole("status")).toContainText("translate it");
  const copy = findings.getByRole("article", { name: title });
  await expect(copy).toContainText("Needs translation");
  await expect(copy.getByRole("region", { name: "CWE" })).toContainText("CWE-601");
  await expect(copy).toContainText("from library template version 1 (en)");

  // The template changes; the finding does not.
  await page.getByRole("link", { name: "Library" }).click();
  await library.getByRole("button", { name: title }).click();
  await article.getByRole("button", { name: "Edit English (en) text" }).click();
  const en = article.getByRole("form", { name: "English (en) text" });
  await en.getByLabel("Title").fill(`Changed ${stamp}`);
  await en.getByRole("button", { name: "Save English (en) text" }).click();
  await expect(library.getByRole("status")).toHaveText("The English (en) text was saved.");
  const list = (await (await page.request.get(`/api/internal/engagements/${g.id}/findings`)).json()) as {
    items: { title: string; translation_needed: boolean }[];
  };
  expect(list.items).toEqual([expect.objectContaining({ title, translation_needed: true })]);

  // Saving a finding as a template asks first.
  await page.getByRole("link", { name: "Engagements" }).click();
  await page.getByRole("button", { name: `Open ${g.name}` }).click();
  await showTab(page, "Findings");
  await findings.getByRole("button", { name: title }).click();
  await copy.getByRole("button", { name: "Save as template" }).click();
  const confirm = copy.getByRole("alertdialog", { name: "Save as template" });
  await expect(confirm).toContainText("Every internal user can read and change the library.");
  await confirm.getByRole("button", { name: "Save to the library" }).click();
  await expect(findings.getByRole("status")).toHaveText(`The finding was saved to the library as “${title}”.`);
  expect(await page.evaluate(() => (window as unknown as { __xss?: number }).__xss)).toBeUndefined();
  expect(dialogs).toEqual([]);

  // The template saved from the German engagement was written in German.
  const templates = (await (await page.request.get("/api/internal/library/templates")).json()) as {
    items: { id: string; title: string; source_locale: string }[];
  };
  const saved = templates.items.find((t) => t.title === title && t.source_locale === "de");
  expect(saved).toBeDefined();
  // Pentesters cannot delete it; admins can.
  const denied = await page.request.delete(`/api/internal/library/templates/${saved?.id ?? ""}`, { headers: { "If-Match": '"1"' } });
  expect(denied.status()).toBe(404);
  const deleted = await adminPage.request.delete(`/api/internal/library/templates/${saved?.id ?? ""}`, { headers: { "If-Match": '"1"' } });
  expect(deleted.status()).toBe(204);
  await adminCtx.close();
});
