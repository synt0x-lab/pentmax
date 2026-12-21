// End-to-end scope items against the real binary and
// MySQL: the engagement's team maintains the scope, imports are all or
// nothing, and a foreign engagement's scope does not exist for others.
import { expect, test, type Page } from "@playwright/test";
import { admin, pentester, signInInternal } from "./users";
import { showTab } from "./tabs";

async function setup(adminPage: Page, ownerEmail: string, stamp: string): Promise<{ id: string; name: string }> {
  const users = (await (await adminPage.request.get("/api/internal/users")).json()) as {
    users: { id: string; email: string }[];
  };
  const owner = users.users.find((u) => u.email === ownerEmail)?.id ?? "";
  const c = await adminPage.request.post("/api/internal/clients", { data: { name: `Scope client ${stamp}` } });
  expect(c.status()).toBe(201);
  const clientId = ((await c.json()) as { id: string }).id;
  const g = await adminPage.request.post("/api/internal/engagements", {
    data: { client_id: clientId, name: `Scope ${stamp}`, owner_id: owner },
  });
  expect(g.status()).toBe(201);
  return (await g.json()) as { id: string; name: string };
}

test("the team maintains the scope and imports a CSV", async ({ page, browser }) => {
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
  const scope = detail.getByRole("region", { name: "Scope" });
  await showTab(page, "Scope");

  // Add a network; the server clears the host bits.
  await scope.getByRole("button", { name: "Add scope item" }).click();
  const form = scope.getByRole("form", { name: "New scope item" });
  await form.getByLabel("Type").selectOption("cidr");
  await form.getByLabel(/^Target/).fill("10.20.0.5/24");
  await form.getByRole("button", { name: "Add" }).click();
  await expect(page.getByRole("status")).toHaveText("The scope item was added.");
  await expect(scope.getByRole("table")).toContainText("10.20.0.0/24");

  // The same target again is refused.
  await scope.getByRole("button", { name: "Add scope item" }).click();
  await form.getByLabel("Type").selectOption("cidr");
  await form.getByLabel(/^Target/).fill("10.20.0.0/24");
  await form.getByLabel("In or out of scope").selectOption("out");
  await form.getByRole("button", { name: "Add" }).click();
  await expect(page.getByRole("alert")).toHaveText("This target is already in the scope list (in or out of scope).");
  await form.getByRole("button", { name: "Cancel" }).click();

  // An import with a bad line stores nothing and names the line.
  await scope.getByRole("button", { name: "Import CSV" }).click();
  const imp = scope.getByRole("region", { name: "Import scope items" });
  const csv = "type;value;in_scope;ports;notes\nip;10.20.0.9;no;22;jump host\ndomain;*.Scope-Test.example;yes;;\n";
  await imp.getByLabel("Or paste the CSV").fill(`${csv}ip_range;10.0.0.0-10.2.0.0;yes;;\n`);
  await imp.getByRole("button", { name: "Check file" }).click();
  await expect(imp.getByRole("alert")).toContainText("Line 4: An IPv4 range can have at most 65,536 addresses");

  // The corrected file is previewed, then imported.
  await imp.getByLabel("Or paste the CSV").fill(csv);
  await imp.getByRole("button", { name: "Check file" }).click();
  await expect(imp.getByRole("list", { name: "Import warnings" })).toContainText("line 2 (10.20.0.9)");
  await imp.getByRole("button", { name: "Import 2 items" }).click();
  await expect(page.getByRole("status")).toHaveText("2 scope items were imported.");
  await expect(scope.getByRole("table").getByRole("row")).toHaveCount(4); // header + 3
  await expect(scope.getByRole("table")).toContainText("*.scope-test.example");
  await expect(scope.getByRole("list", { name: "Scope warnings" })).toHaveText(
    "10.20.0.9 (ports 22) is excluded from the in-scope 10.20.0.0/24.",
  );

  // Delete with confirmation.
  await scope.getByRole("button", { name: "Delete 10.20.0.9" }).click();
  await scope.getByRole("group", { name: "Delete 10.20.0.9?" }).getByRole("button", { name: "Yes, delete" }).click();
  await expect(page.getByRole("status")).toHaveText("10.20.0.9 was removed from the scope.");
  await expect(scope.getByRole("list", { name: "Scope warnings" })).toHaveCount(0);
});

test("the scope of a foreign engagement does not exist", async ({ page, browser }) => {
  const stamp = `${String(Date.now())}-b`;
  const adminCtx = await browser.newContext();
  const adminPage = await adminCtx.newPage();
  await signInInternal(adminPage, admin);
  const g = await setup(adminPage, admin.email, stamp);
  const added = await adminPage.request.post(`/api/internal/engagements/${g.id}/scope`, {
    data: { type: "domain", value: "secret.example", in_scope: true },
  });
  expect(added.status()).toBe(201);
  const item = (await added.json()) as { id: string };
  await adminCtx.close();

  await signInInternal(page, pentester);
  const missing = "01900000-0000-7000-8000-000000000000";
  for (const eid of [g.id, missing]) {
    const base = `/api/internal/engagements/${eid}/scope`;
    expect((await page.request.get(base)).status()).toBe(404);
    expect((await page.request.post(base, { data: { type: "ip", value: "10.0.0.1", in_scope: true } })).status()).toBe(404);
    expect((await page.request.post(`${base}/import`, { data: { csv: "type,value,in_scope\nip,10.0.0.1,yes\n" } })).status()).toBe(404);
    expect((await page.request.delete(`${base}/${item.id}`, { headers: { "If-Match": '"1"' } })).status()).toBe(404);
  }
});
