// End-to-end engagements and teams against the real binary
// and MySQL: admins create and staff engagements; pentesters see only the
// engagements they are assigned to, and the clients of those.
import { expect, test, type Page } from "@playwright/test";
import { admin, pentester, signInInternal } from "./users";

interface Created {
  id: string;
  name: string;
}

async function userId(adminPage: Page, email: string): Promise<string> {
  const res = await adminPage.request.get("/api/internal/users");
  expect(res.status()).toBe(200);
  const { users } = (await res.json()) as { users: { id: string; email: string }[] };
  const u = users.find((x) => x.email === email);
  if (u === undefined) {
    throw new Error(`no user ${email}`);
  }
  return u.id;
}

async function createClient(adminPage: Page, name: string, notes = ""): Promise<Created> {
  const res = await adminPage.request.post("/api/internal/clients", { data: { name, notes } });
  expect(res.status()).toBe(201);
  return (await res.json()) as Created;
}

async function createEngagement(adminPage: Page, clientId: string, name: string, ownerId: string): Promise<Created> {
  const res = await adminPage.request.post("/api/internal/engagements", {
    data: { client_id: clientId, name, owner_id: ownerId },
  });
  expect(res.status()).toBe(201);
  return (await res.json()) as Created;
}

test("admin creates an engagement and staffs it", async ({ page }) => {
  await signInInternal(page, admin);
  const stamp = String(Date.now());
  const client = await createClient(page, `Staffing ${stamp}`);

  await page.getByRole("link", { name: "Engagements" }).click();
  await expect(page.getByRole("heading", { name: "Engagements" })).toBeVisible();
  await page.getByRole("button", { name: "New engagement" }).click();
  const form = page.getByRole("form", { name: "New engagement" });
  await form.getByLabel("Client").selectOption({ label: client.name });
  const name = `Web app ${stamp}`;
  await form.getByLabel("Name").fill(name);
  await form.getByLabel("Owner").selectOption({ label: `${admin.name} (${admin.email})` });
  await form.getByLabel("Description").fill("Scope: the web app");
  await form.getByRole("button", { name: "Create engagement" }).click();
  await expect(page.getByRole("status")).toHaveText(`${name} was created.`);

  const detail = page.getByRole("region", { name });
  const team = detail.getByRole("region", { name: "Team" }).getByRole("listitem");
  await expect(team).toHaveCount(1);
  await expect(team.first()).toContainText("Owner");

  const add = detail.getByRole("form", { name: "Add team member" });
  await add.getByLabel("Add team member").selectOption({ label: `${pentester.name} (${pentester.email})` });
  await add.getByRole("button", { name: "Add" }).click();
  await expect(page.getByRole("status")).toHaveText("The team member was added.");
  await expect(team).toHaveCount(2);

  // The owner cannot be removed, neither here nor through the API.
  await expect(detail.getByRole("button", { name: "Remove" })).toHaveCount(1);
  const g = (await (await page.request.get("/api/internal/engagements")).json()) as {
    engagements: { id: string; name: string }[];
  };
  const id = g.engagements.find((e) => e.name === name)?.id ?? "";
  const adminId = await userId(page, admin.email);
  const refused = await page.request.delete(`/api/internal/engagements/${id}/assignments/${adminId}`);
  expect(refused.status()).toBe(409);
  expect(((await refused.json()) as { code: string }).code).toBe("owner_assignment");

  // A client with engagements cannot be deleted.
  const cur = await page.request.get(`/api/internal/clients/${client.id}`);
  const del = await page.request.delete(`/api/internal/clients/${client.id}`, {
    headers: { "If-Match": cur.headers()["etag"] ?? "" },
  });
  expect(del.status()).toBe(409);
  expect(((await del.json()) as { code: string }).code).toBe("client_in_use");

  await detail.getByRole("button", { name: "Delete engagement" }).click();
  await detail.getByRole("button", { name: "Yes, delete" }).click();
  await expect(page.getByRole("status")).toHaveText(`${name} was deleted.`);
  await expect(page.getByRole("row").filter({ hasText: name })).toHaveCount(0);
});

test("pentesters see only their engagements and those clients", async ({ page, browser }) => {
  const adminCtx = await browser.newContext();
  const adminPage = await adminCtx.newPage();
  await signInInternal(adminPage, admin);
  const stamp = String(Date.now());
  const peteId = await userId(adminPage, pentester.email);
  const adaId = await userId(adminPage, admin.email);
  const ownClient = await createClient(adminPage, `Own client ${stamp}`, "Internal pricing notes");
  const foreignClient = await createClient(adminPage, `Foreign client ${stamp}`);
  const own = await createEngagement(adminPage, ownClient.id, `Own ${stamp}`, peteId);
  const foreign = await createEngagement(adminPage, foreignClient.id, `Foreign ${stamp}`, adaId);

  await signInInternal(page, pentester);
  await page.getByRole("link", { name: "Engagements" }).click();
  await expect(page.getByRole("row").filter({ hasText: own.name })).toHaveCount(1);
  await expect(page.getByRole("row").filter({ hasText: foreign.name })).toHaveCount(0);
  await expect(page.getByRole("button", { name: "New engagement" })).toHaveCount(0);
  await page.getByRole("button", { name: `Open ${own.name}` }).click();
  const detail = page.getByRole("region", { name: own.name });
  await expect(detail.getByRole("button", { name: "Delete engagement" })).toHaveCount(0);
  await expect(detail.getByRole("form", { name: "Add team member" })).toHaveCount(0);

  // A foreign engagement answers exactly like a missing one.
  const missing = "01900000-0000-7000-8000-000000000000";
  const f = await page.request.get(`/api/internal/engagements/${foreign.id}`);
  const m = await page.request.get(`/api/internal/engagements/${missing}`);
  expect(f.status()).toBe(404);
  expect(m.status()).toBe(404);
  const strip = async (r: typeof f) => {
    const body = (await r.json()) as Record<string, unknown>;
    delete body["request_id"];
    return body;
  };
  expect(await strip(f)).toEqual(await strip(m));
  // Changes are for admins only.
  expect((await page.request.post("/api/internal/engagements", { data: {} })).status()).toBe(404);
  expect((await page.request.put(`/api/internal/engagements/${own.id}/assignments/${peteId}`)).status()).toBe(404);

  // The client of the own engagement is visible, without its notes.
  const oc = await page.request.get(`/api/internal/clients/${ownClient.id}`);
  expect(oc.status()).toBe(200);
  expect(Object.keys((await oc.json()) as object)).not.toContain("notes");
  expect((await page.request.get(`/api/internal/clients/${foreignClient.id}`)).status()).toBe(404);
  await page.getByRole("link", { name: "Clients" }).click();
  await expect(page.getByRole("row").filter({ hasText: ownClient.name })).toHaveCount(1);
  await expect(page.getByRole("row").filter({ hasText: foreignClient.name })).toHaveCount(0);

  // Handing the engagement to someone else and unassigning the pentester
  // takes access away with the next request.
  const cur = await adminPage.request.get(`/api/internal/engagements/${own.id}`);
  const moved = await adminPage.request.put(`/api/internal/engagements/${own.id}`, {
    data: { name: own.name, owner_id: adaId },
    headers: { "If-Match": cur.headers()["etag"] ?? "" },
  });
  expect(moved.status()).toBe(200);
  expect((await adminPage.request.delete(`/api/internal/engagements/${own.id}/assignments/${peteId}`)).status()).toBe(204);
  expect((await page.request.get(`/api/internal/engagements/${own.id}`)).status()).toBe(404);
  expect((await page.request.get(`/api/internal/clients/${ownClient.id}`)).status()).toBe(404);
  await adminCtx.close();
});
