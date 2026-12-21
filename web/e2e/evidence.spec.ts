// End-to-end evidence against the real binary,
// MySQL and the volume backend: a pentester adds a hostile PNG (metadata
// and an HTML tail) by file input and another by pasting, references it from
// the finding's Markdown and sees the re-encoded preview inline. The
// original downloads unchanged as an attachment; referenced evidence cannot
// be deleted; a foreign finding's evidence does not exist.
import { createHash } from "node:crypto";
import { deflateSync } from "node:zlib";
import { expect, test, type Page } from "@playwright/test";
import { admin, pentester, signInInternal } from "./users";
import { showTab } from "./tabs";

const crcTable = Array.from({ length: 256 }, (_, n) => {
  let c = n;
  for (let k = 0; k < 8; k++) {
    c = c & 1 ? 0xedb88320 ^ (c >>> 1) : c >>> 1;
  }
  return c >>> 0;
});

function crc32(b: Buffer): number {
  let c = 0xffffffff;
  for (const x of b) {
    c = (crcTable[(c ^ x) & 0xff] ?? 0) ^ (c >>> 8);
  }
  return (c ^ 0xffffffff) >>> 0;
}

function chunk(type: string, data: Buffer): Buffer {
  const len = Buffer.alloc(4);
  len.writeUInt32BE(data.length);
  const body = Buffer.concat([Buffer.from(type, "latin1"), data]);
  const crc = Buffer.alloc(4);
  crc.writeUInt32BE(crc32(body));
  return Buffer.concat([len, body, crc]);
}

/** A w×h RGB PNG with a tEXt chunk and bytes after IEND. */
function hostilePNG(w: number, h: number): Buffer {
  const ihdr = Buffer.alloc(13);
  ihdr.writeUInt32BE(w, 0);
  ihdr.writeUInt32BE(h, 4);
  ihdr.set([8, 2, 0, 0, 0], 8);
  const rows = Buffer.alloc((w * 3 + 1) * h);
  for (let y = 0; y < h; y++) {
    for (let x = 0; x < w; x++) {
      rows.set([x * 4, y * 4, 200], y * (w * 3 + 1) + 1 + x * 3);
    }
  }
  return Buffer.concat([
    Buffer.from([0x89, 0x50, 0x4e, 0x47, 0x0d, 0x0a, 0x1a, 0x0a]),
    chunk("IHDR", ihdr),
    chunk("tEXt", Buffer.from("Comment\0GPS 47.49N <script>window.__xss=1</script>", "latin1")),
    chunk("IDAT", deflateSync(rows)),
    chunk("IEND", Buffer.alloc(0)),
    Buffer.from("<html><script>window.__xss=2</script></html>"),
  ]);
}

async function setup(adminPage: Page, ownerEmail: string, stamp: string) {
  const users = (await (await adminPage.request.get("/api/internal/users")).json()) as { users: { id: string; email: string }[] };
  const owner = users.users.find((u) => u.email === ownerEmail)?.id ?? "";
  const c = await adminPage.request.post("/api/internal/clients", { data: { name: `Evidence client ${stamp}` } });
  expect(c.status()).toBe(201);
  const g = await adminPage.request.post("/api/internal/engagements", {
    data: { client_id: ((await c.json()) as { id: string }).id, name: `Evidence ${stamp}`, owner_id: owner },
  });
  expect(g.status()).toBe(201);
  const engagement = (await g.json()) as { id: string; name: string };
  const f = await adminPage.request.post(`/api/internal/engagements/${engagement.id}/findings`, {
    data: { title: `Exposed admin panel ${stamp}`, severity: "high" },
  });
  expect(f.status()).toBe(201);
  return { engagement, finding: (await f.json()) as { id: string; title: string } };
}

test("evidence is uploaded, pasted, referenced and shown from a clean copy", async ({ page, browser }) => {
  const stamp = `${String(Date.now())}-a`;
  const adminCtx = await browser.newContext();
  const adminPage = await adminCtx.newPage();
  await signInInternal(adminPage, admin);
  const { engagement, finding } = await setup(adminPage, pentester.email, stamp);
  await adminCtx.close();

  const dialogs: string[] = [];
  page.on("dialog", (d) => {
    dialogs.push(d.message());
    void d.dismiss();
  });

  await signInInternal(page, pentester);
  await page.getByRole("link", { name: "Engagements" }).click();
  await page.getByRole("button", { name: `Open ${engagement.name}` }).click();
  const findings = page.getByRole("region", { name: engagement.name }).getByRole("region", { name: "Findings" });
  await showTab(page, "Findings");
  await findings.getByRole("button", { name: finding.title }).click();
  const article = findings.getByRole("article", { name: finding.title });
  const evidence = article.getByRole("region", { name: "Evidence" });
  await expect(evidence).toContainText("No evidence yet.");

  // Upload by file input.
  const png = hostilePNG(40, 30);
  await evidence.getByLabel("Add evidence").setInputFiles({ name: "admin panel.png", mimeType: "image/png", buffer: png });
  await expect(evidence.getByRole("status")).toContainText("admin panel.png was added as evidence 1.");
  const list = evidence.getByRole("list", { name: "Evidence" });
  const thumb = list.getByRole("img", { name: "Evidence 1" });
  await expect(thumb).toBeVisible();
  // The preview loaded under the page's CSP (img-src 'self').
  await expect.poll(() => thumb.evaluate((i: HTMLImageElement) => i.naturalWidth)).toBe(40);
  await expect(list).toContainText(createHash("sha256").update(png).digest("hex").slice(0, 16));

  // Paste an image outside any text field.
  await page.evaluate((bytes) => {
    const dt = new DataTransfer();
    dt.items.add(new File([new Uint8Array(bytes)], "image.png", { type: "image/png" }));
    document.body.dispatchEvent(new ClipboardEvent("paste", { clipboardData: dt, bubbles: true, cancelable: true }));
  }, [...png]);
  await expect(evidence.getByRole("status")).toContainText(/pasted-.*\.png was added as evidence 2\./);

  // Caption, then reference from the description.
  await evidence.getByRole("button", { name: "Edit the caption of evidence 1" }).click();
  await evidence.getByRole("textbox", { name: "Caption of evidence 1" }).fill("Admin panel without login");
  await evidence.getByRole("button", { name: "Save" }).click();
  await expect(evidence.getByRole("status")).toHaveText("The caption of evidence 1 was saved.");

  await article.getByRole("button", { name: "Edit", exact: true }).click();
  const form = findings.getByRole("form", { name: "Edit finding" });
  await form.getByRole("textbox", { name: "Description" }).fill("The panel opens without a login:\n\n![admin panel](evidence:1)");
  await form.getByRole("tab", { name: "Preview" }).first().click();
  await expect(form.getByRole("tabpanel", { name: "Description preview" }).getByRole("img", { name: "admin panel" })).toBeVisible();
  await form.getByRole("button", { name: "Save finding" }).click();
  await expect(findings.getByRole("status").first()).toContainText("was saved");

  const shown = article.getByLabel("Description").getByRole("img", { name: "admin panel" });
  await expect(shown).toBeVisible();
  await expect(article.getByLabel("Description").getByRole("figure", { name: "Evidence 1: Admin panel without login" })).toBeVisible();
  const src = (await shown.getAttribute("src")) ?? "";
  expect(src).toMatch(new RegExp(`/api/internal/engagements/${engagement.id}/findings/${finding.id}/evidence/[0-9a-f-]+/preview$`));

  // The preview is a clean PNG served inline with a locked-down CSP.
  const preview = await page.request.get(src);
  expect(preview.status()).toBe(200);
  const ph = preview.headers();
  expect(ph["content-type"]).toBe("image/png");
  expect(ph["content-disposition"]).toBe("inline");
  expect(ph["x-content-type-options"]).toBe("nosniff");
  expect(ph["content-security-policy"]).toMatch(/^sandbox; default-src 'none'/);
  const body = (await preview.body()).toString("latin1");
  for (const s of ["<script", "GPS", "<html", "tEXt"]) {
    expect(body, s).not.toContain(s);
  }

  // The original is the exact upload, as an attachment.
  const original = await page.request.get(src.replace(/\/preview$/, "/content"));
  expect(Buffer.compare(await original.body(), png)).toBe(0);
  expect(original.headers()["content-disposition"]).toContain("attachment;");

  // Referenced evidence cannot be deleted.
  await evidence.getByRole("button", { name: "Delete evidence 1" }).click();
  await evidence.getByRole("group", { name: "Delete evidence 1?" }).getByRole("button", { name: "Yes, delete" }).click();
  await expect(evidence.getByRole("alert")).toContainText("Remove the reference");
  // Unreferenced evidence can.
  await evidence.getByRole("button", { name: "Delete evidence 2" }).click();
  await evidence.getByRole("group", { name: "Delete evidence 2?" }).getByRole("button", { name: "Yes, delete" }).click();
  await expect(evidence.getByRole("status")).toHaveText("Evidence 2 was deleted.");

  expect(await page.evaluate(() => (window as unknown as { __xss?: number }).__xss)).toBeUndefined();
  expect(dialogs).toEqual([]);
});

test("the evidence of a foreign finding does not exist", async ({ page, browser }) => {
  const stamp = `${String(Date.now())}-b`;
  const adminCtx = await browser.newContext();
  const adminPage = await adminCtx.newPage();
  await signInInternal(adminPage, admin);
  const { engagement, finding } = await setup(adminPage, admin.email, stamp);
  const base = `/api/internal/engagements/${engagement.id}/findings/${finding.id}/evidence`;
  const added = await adminPage.request.post(`${base}?filename=secret.png`, {
    headers: { "Content-Type": "application/octet-stream" },
    data: hostilePNG(4, 4),
  });
  expect(added.status()).toBe(201);
  const ev = (await added.json()) as { id: string; version: number };
  await adminCtx.close();

  await signInInternal(page, pentester);
  expect((await page.request.get(base)).status()).toBe(404);
  expect((await page.request.get(`${base}/${ev.id}/preview`)).status()).toBe(404);
  expect((await page.request.get(`${base}/${ev.id}/content`)).status()).toBe(404);
  expect((await page.request.get(`/api/internal/engagements/${engagement.id}/storage`)).status()).toBe(404);
  const up = await page.request.post(`${base}?filename=x.png`, { headers: { "Content-Type": "application/octet-stream" }, data: Buffer.from("x") });
  expect(up.status()).toBe(404);
  const del = await page.request.delete(`${base}/${ev.id}`, { headers: { "If-Match": `"${String(ev.version)}"` } });
  expect(del.status()).toBe(404);
});
