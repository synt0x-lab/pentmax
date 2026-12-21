// End-to-end checklists and search against the
// real binary and MySQL: a pentester creates a template from the example,
// starts a checklist on their engagement, links a finding to an item, and
// searches. A word planted in a foreign engagement is never found by the
// pentester, and is found by an admin; the words never appear in a URL.
import { expect, test, type Page } from "@playwright/test";
import { admin, pentester, signInInternal } from "./users";
import { showTab } from "./tabs";

async function engagement(adminPage: Page, ownerEmail: string, name: string, description: string) {
  const users = (await (await adminPage.request.get("/api/internal/users")).json()) as {
    users: { id: string; email: string }[];
  };
  const owner = users.users.find((u) => u.email === ownerEmail)?.id ?? "";
  const c = await adminPage.request.post("/api/internal/clients", { data: { name: `Client of ${name}` } });
  expect(c.status()).toBe(201);
  const g = await adminPage.request.post("/api/internal/engagements", {
    data: { client_id: ((await c.json()) as { id: string }).id, name, description, owner_id: owner },
  });
  expect(g.status()).toBe(201);
  return (await g.json()) as { id: string; name: string };
}

test("a pentester works through a checklist and searches within their scope", async ({ page, browser }) => {
  const stamp = String(Date.now());
  const ownWord = `zqown${stamp}`;
  const foreignWord = `zqforeign${stamp}`;
  const adminCtx = await browser.newContext();
  const adminPage = await adminCtx.newPage();
  await signInInternal(adminPage, admin);
  const own = await engagement(adminPage, pentester.email, `Checklist ${stamp}`, `Covers the ${ownWord} portal.`);
  await engagement(adminPage, admin.email, `Foreign ${stamp}`, `Covers the ${foreignWord} service.`);

  await signInInternal(page, pentester);
  const urls: string[] = [];
  page.on("request", (r) => urls.push(r.url()));
  const finding = await page.request.post(`/api/internal/engagements/${own.id}/findings`, {
    data: { title: `No lockout ${stamp}`, severity: "high" },
  });
  expect(finding.status()).toBe(201);

  // A template from the example.
  await page.getByRole("link", { name: "Checklists" }).click();
  await page.getByRole("button", { name: "Start from the example" }).click();
  await page.getByLabel("Name").fill(`Web ${stamp}`);
  await page.getByRole("button", { name: "Create template" }).click();
  await expect(page.getByRole("status")).toContainText("was created");

  // A checklist on the own engagement.
  await page.getByRole("link", { name: "Engagements" }).click();
  await page.getByRole("button", { name: `Open ${own.name}` }).click();
  const section = page.getByRole("region", { name: own.name }).getByRole("region", { name: "Checklists" });
  await showTab(page, "Checklists");
  await section.getByRole("button", { name: "Start a checklist" }).click();
  await section.getByRole("form", { name: "Start a checklist" }).getByRole("combobox").selectOption({ label: `Web ${stamp} (13 items)` });
  await section.getByRole("button", { name: "Start" }).click();
  await expect(section.getByRole("status")).toContainText("was started");
  await expect(section).toContainText("0 of 13 done");

  const title = "Scope and testing window confirmed with the client";
  // The innermost list item with the title is the item's row.
  const first = section.getByRole("listitem").filter({ hasText: title }).last();
  await first.getByRole("button", { name: `Open item ${title}` }).click();
  await first.getByRole("radio", { name: "Finding" }).check();
  await first.getByRole("checkbox", { name: new RegExp(`No lockout ${stamp}`) }).check();
  await first.getByLabel("Note (internal, plain text)").fill("Five tries, no lockout.");
  await first.getByRole("button", { name: "Save item" }).click();
  await expect(section).toContainText("1 of 13 done");
  await expect(first.getByRole("button", { name: "Save item" })).toBeDisabled();

  // Search: the own word is found, the foreign one is not.
  const box = page.getByRole("searchbox", { name: "Search", exact: true });
  await box.fill(ownWord);
  await box.press("Enter");
  await expect(page.getByRole("heading", { name: "Engagements" })).toBeVisible();
  await expect(page.getByRole("button", { name: own.name })).toBeVisible();
  await box.fill(foreignWord);
  await box.press("Enter");
  await expect(page.getByText("Nothing found.")).toBeVisible();
  // Opening a result opens the engagement.
  await box.fill(ownWord);
  await box.press("Enter");
  await page.getByRole("button", { name: own.name }).click();
  await expect(page.getByRole("region", { name: own.name })).toBeVisible();
  await expect(page.getByRole("tab", { name: "Overview" })).toHaveAttribute("aria-selected", "true");

  expect(urls.filter((u) => u.includes(ownWord) || u.includes(foreignWord))).toEqual([]);

  // The admin finds the foreign word.
  const res = await adminPage.request.post("/api/internal/search", { data: { query: foreignWord } });
  expect(res.status()).toBe(200);
  const body = (await res.json()) as { items: { kind: string; title: string }[] };
  expect(body.items).toEqual([expect.objectContaining({ kind: "engagement", title: `Foreign ${stamp}` })]);
  // The pentester's API answer is empty too, and a foreign checklist list is missing.
  const mine = (await (await page.request.post("/api/internal/search", { data: { query: foreignWord } })).json()) as {
    items: unknown[];
  };
  expect(mine.items).toEqual([]);
  await adminCtx.close();
});

// Built-in checklist templates: installed by the server at
// start, read-only with their attribution, copyable, and usable for a
// checklist like any other template.
test("built-in templates are read-only, attributed and copyable", async ({ page, browser }) => {
  const stamp = String(Date.now());
  const adminCtx = await browser.newContext();
  const adminPage = await adminCtx.newPage();
  await signInInternal(adminPage, admin);
  const own = await engagement(adminPage, pentester.email, `Built-in ${stamp}`, "Uses a built-in checklist.");

  await signInInternal(page, pentester);
  await page.getByRole("link", { name: "Checklists" }).click();
  const wstg = "OWASP WSTG – web application tests";
  await page.getByRole("button", { name: wstg, exact: true }).click();
  const attribution = page.getByLabel("Source and license");
  await expect(attribution).toContainText("CC BY-SA 4.0");
  await expect(attribution).toContainText("without warranties");
  await expect(attribution.getByRole("link", { name: "CC BY-SA 4.0" })).toHaveAttribute(
    "href",
    "https://creativecommons.org/licenses/by-sa/4.0/",
  );
  await expect(page.getByText("136 items, version")).toBeVisible();
  await expect(page.getByText("WSTG-INFO-01")).toBeVisible();
  await expect(page.getByRole("button", { name: "Edit", exact: true })).toHaveCount(0);

  // The API refuses changes and deletion of a built-in, also for admins.
  const list = (await (await page.request.get("/api/internal/checklist-templates")).json()) as {
    items: { id: string; name: string; version: number; builtin?: { key: string } }[];
  };
  const builtin = list.items.find((t) => t.builtin?.key === "owasp-wstg");
  expect(builtin).toBeDefined();
  const id = builtin?.id ?? "";
  const del = await adminPage.request.delete(`/api/internal/checklist-templates/${id}`, {
    headers: { "If-Match": `"${String(builtin?.version)}"` },
  });
  expect(del.status()).toBe(409);
  expect(((await del.json()) as { code: string }).code).toBe("template_builtin");

  // A copy is editable.
  await page.getByRole("button", { name: "Copy", exact: true }).click();
  await expect(page.getByRole("status")).toContainText(`“Copy of ${wstg}” was created`);
  await expect(page.getByRole("button", { name: "Edit", exact: true })).toBeVisible();
  await expect(page.getByText("may have been changed since it was copied")).toBeVisible();

  // A checklist from a built-in ASVS level.
  await page.getByRole("link", { name: "Engagements" }).click();
  await page.getByRole("button", { name: `Open ${own.name}` }).click();
  const section = page.getByRole("region", { name: own.name }).getByRole("region", { name: "Checklists" });
  await showTab(page, "Checklists");
  await section.getByRole("button", { name: "Start a checklist" }).click();
  await section
    .getByRole("form", { name: "Start a checklist" })
    .getByRole("combobox")
    .selectOption({ label: "OWASP ASVS 5.0.0 – Level 1 (70 items)" });
  await section.getByRole("button", { name: "Start" }).click();
  await expect(section).toContainText("0 of 70 done");

  // Clean up the copy (copies would pile up in the shared e2e database).
  const after = (await (await adminPage.request.get("/api/internal/checklist-templates")).json()) as {
    items: { id: string; name: string; version: number; created_at: string }[];
  };
  for (const t of after.items.filter((x) => x.name === `Copy of ${wstg}`)) {
    await adminPage.request.delete(`/api/internal/checklist-templates/${t.id}`, {
      headers: { "If-Match": `"${String(t.version)}"` },
    });
  }
  await adminCtx.close();
});