// End-to-end engagement files against the real
// binary, MySQL and the volume backend: the team uploads, downloads the
// exact bytes as an attachment and deletes; uploads are raw octet-stream
// bodies only; a foreign engagement's files do not exist for others.
import { createHash } from "node:crypto";
import { expect, test, type Page } from "@playwright/test";
import { admin, pentester, signInInternal } from "./users";
import { showTab } from "./tabs";

async function setup(adminPage: Page, ownerEmail: string, stamp: string): Promise<{ id: string; name: string }> {
  const users = (await (await adminPage.request.get("/api/internal/users")).json()) as {
    users: { id: string; email: string }[];
  };
  const owner = users.users.find((u) => u.email === ownerEmail)?.id ?? "";
  const c = await adminPage.request.post("/api/internal/clients", { data: { name: `Files client ${stamp}` } });
  expect(c.status()).toBe(201);
  const clientId = ((await c.json()) as { id: string }).id;
  const g = await adminPage.request.post("/api/internal/engagements", {
    data: { client_id: clientId, name: `Files ${stamp}`, owner_id: owner },
  });
  expect(g.status()).toBe(201);
  return (await g.json()) as { id: string; name: string };
}

test("the team uploads, downloads and deletes a file", async ({ page, browser }) => {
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
  const files = detail.getByRole("region", { name: "Files" });
  await showTab(page, "Files");
  await expect(files).toContainText("No files yet.");

  // HTML content: stored as is, but never served as a document.
  const content = Buffer.from("<html><script>alert(1)</script></html>\n".repeat(5000));
  const name = "Bericht – été.html";
  await files.getByLabel("Upload file").setInputFiles({ name, mimeType: "text/html", buffer: content });
  await expect(page.getByRole("status")).toHaveText(`${name} was uploaded.`);
  const link = files.getByRole("link", { name });
  await expect(link).toBeVisible();
  const sha = createHash("sha256").update(content).digest("hex");
  await expect(files.getByRole("table")).toContainText(sha.slice(0, 16));

  // The download is an attachment with the exact bytes and safe headers.
  const href = (await link.getAttribute("href")) ?? "";
  const res = await page.request.get(href);
  expect(res.status()).toBe(200);
  expect(Buffer.compare(await res.body(), content)).toBe(0);
  const h = res.headers();
  expect(h["content-type"]).toBe("application/octet-stream");
  expect(h["content-disposition"]).toContain("attachment;");
  expect(h["content-disposition"]).toContain("filename*=UTF-8''Bericht%20%E2%80%93%20%C3%A9t%C3%A9.html");
  expect(h["x-content-type-options"]).toBe("nosniff");
  expect(h["content-security-policy"]).toMatch(/^sandbox;/);

  // The browser downloads instead of navigating.
  const downloadPromise = page.waitForEvent("download");
  await link.click();
  const download = await downloadPromise;
  expect(download.suggestedFilename()).toBe(name);

  // Delete with confirmation; the content is gone.
  await files.getByRole("button", { name: `Delete ${name}` }).click();
  await files.getByRole("group", { name: `Delete ${name}?` }).getByRole("button", { name: "Yes, delete" }).click();
  await expect(page.getByRole("status")).toHaveText(`${name} was deleted.`);
  await expect(files).toContainText("No files yet.");
  expect((await page.request.get(href)).status()).toBe(404);
});

test("uploads accept only raw octet-stream bodies", async ({ page }) => {
  await signInInternal(page, admin);
  const g = await setup(page, admin.email, `${String(Date.now())}-c`);
  const url = `/api/internal/engagements/${g.id}/files?filename=a.txt`;
  // A form-encodable body (what a cross-site form could send) is refused.
  for (const contentType of ["text/plain", "application/x-www-form-urlencoded", "application/json"]) {
    const res = await page.request.post(url, { headers: { "Content-Type": contentType }, data: "abc" });
    expect(res.status(), contentType).toBe(415);
  }
  const bad = await page.request.post(`/api/internal/engagements/${g.id}/files?filename=..`, {
    headers: { "Content-Type": "application/octet-stream" },
    data: Buffer.from("abc"),
  });
  expect(bad.status()).toBe(400);
  const ok = await page.request.post(url, {
    headers: { "Content-Type": "application/octet-stream" },
    data: Buffer.from("abc"),
  });
  expect(ok.status()).toBe(201);
});

test("the files of a foreign engagement do not exist", async ({ page, browser }) => {
  const stamp = `${String(Date.now())}-b`;
  const adminCtx = await browser.newContext();
  const adminPage = await adminCtx.newPage();
  await signInInternal(adminPage, admin);
  const g = await setup(adminPage, admin.email, stamp);
  const added = await adminPage.request.post(`/api/internal/engagements/${g.id}/files?filename=secret.txt`, {
    headers: { "Content-Type": "application/octet-stream" },
    data: Buffer.from("confidential"),
  });
  expect(added.status()).toBe(201);
  const file = (await added.json()) as { id: string };
  await adminCtx.close();

  await signInInternal(page, pentester);
  const missing = "01900000-0000-7000-8000-000000000000";
  for (const eid of [g.id, missing]) {
    const base = `/api/internal/engagements/${eid}/files`;
    expect((await page.request.get(base)).status()).toBe(404);
    expect((await page.request.get(`${base}/${file.id}/content`)).status()).toBe(404);
    expect((await page.request.delete(`${base}/${file.id}`)).status()).toBe(404);
    const up = await page.request.post(`${base}?filename=x.txt`, {
      headers: { "Content-Type": "application/octet-stream" },
      data: Buffer.from("x"),
    });
    expect(up.status()).toBe(404);
  }
});
