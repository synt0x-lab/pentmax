// End-to-end report templates against the real binary,
// MySQL and the template directory: the built-in template is installed and
// cannot be deleted; an admin downloads it, uploads a derived template and a
// new version through the page, sees a refused package explained, gets the
// exact package back and deletes an unused version; previews the DOCX of
// both built-in templates. Pentesters only list the
// templates (to choose one for a report).
import { createHash } from "node:crypto";
import { readFile } from "node:fs/promises";
import { crc32, inflateRawSync } from "node:zlib";
import { expect, test, type Page } from "@playwright/test";
import { admin, pentester, signInInternal } from "./users";

/** A ZIP with stored (uncompressed) entries and UTF-8 names. */
function zip(files: Record<string, Buffer>): Buffer {
  const local: Buffer[] = [];
  const central: Buffer[] = [];
  let offset = 0;
  for (const [name, data] of Object.entries(files)) {
    const fname = Buffer.from(name, "utf8");
    const crc = crc32(data);
    const header = Buffer.alloc(30);
    header.writeUInt32LE(0x04034b50, 0);
    header.writeUInt16LE(20, 4);
    header.writeUInt16LE(0x0800, 6);
    header.writeUInt32LE(0x00210000, 10); // 1980-01-01 00:00
    header.writeUInt32LE(crc, 14);
    header.writeUInt32LE(data.length, 18);
    header.writeUInt32LE(data.length, 22);
    header.writeUInt16LE(fname.length, 26);
    local.push(header, fname, data);
    const dir = Buffer.alloc(46);
    dir.writeUInt32LE(0x02014b50, 0);
    dir.writeUInt16LE(20, 4);
    dir.writeUInt16LE(20, 6);
    dir.writeUInt16LE(0x0800, 8);
    dir.writeUInt32LE(0x00210000, 12);
    dir.writeUInt32LE(crc, 16);
    dir.writeUInt32LE(data.length, 20);
    dir.writeUInt32LE(data.length, 24);
    dir.writeUInt16LE(fname.length, 28);
    dir.writeUInt32LE(offset, 42);
    central.push(dir, fname);
    offset += header.length + fname.length + data.length;
  }
  const cd = Buffer.concat(central);
  const end = Buffer.alloc(22);
  end.writeUInt32LE(0x06054b50, 0);
  const count = Object.keys(files).length;
  end.writeUInt16LE(count, 8);
  end.writeUInt16LE(count, 10);
  end.writeUInt32LE(cd.length, 12);
  end.writeUInt32LE(offset, 16);
  return Buffer.concat([...local, cd, end]);
}

/** The entries of a ZIP from the server (stored or deflated, no ZIP64). */
function unzip(b: Buffer): Record<string, Buffer> {
  const eocd = b.lastIndexOf(Buffer.from([0x50, 0x4b, 0x05, 0x06]));
  const count = b.readUInt16LE(eocd + 10);
  let p = b.readUInt32LE(eocd + 16);
  const out: Record<string, Buffer> = {};
  for (let i = 0; i < count; i++) {
    const method = b.readUInt16LE(p + 10);
    const size = b.readUInt32LE(p + 20);
    const nameLen = b.readUInt16LE(p + 28);
    const extraLen = b.readUInt16LE(p + 30);
    const commentLen = b.readUInt16LE(p + 32);
    const at = b.readUInt32LE(p + 42);
    const name = b.toString("utf8", p + 46, p + 46 + nameLen);
    const start = at + 30 + b.readUInt16LE(at + 26) + b.readUInt16LE(at + 28);
    const raw = b.subarray(start, start + size);
    out[name] = method === 0 ? Buffer.from(raw) : inflateRawSync(raw);
    p += 46 + nameLen + extraLen + commentLen;
  }
  return out;
}

interface Listed {
  items: { id: string; name: string; versions: { id: string; number: number }[] }[];
}

async function listTemplates(page: Page): Promise<Listed> {
  return (await (await page.request.get("/api/internal/report-templates")).json()) as Listed;
}

/** A template derived from the built-in one: its catalog, a tiny main.typ. */
function derived(name: string, en: Buffer, greeting: string, main?: string): Buffer {
  const catalog = { ...(JSON.parse(en.toString("utf8")) as Record<string, string>), "e2e.hello": greeting };
  return zip({
    "template.json": Buffer.from(JSON.stringify({ format: 1, name, title: `E2E ${name}`, description: "Derived in a test", data_schema: 1 })),
    "main.typ": Buffer.from(main ?? '#import "pentmax/i18n.typ": t\n#let data = json("data.json")\n= #t("e2e.hello", name: data.engagement.name)\n'),
    "i18n/en.json": Buffer.from(JSON.stringify(catalog)),
  });
}

test("admins manage report templates; built-in versions stay", async ({ page }) => {
  await signInInternal(page, admin);
  await page.getByRole("link", { name: "Report templates" }).click();

  // The built-in template is installed and says why it cannot be deleted.
  const def = page.getByRole("region", { name: "Template default" });
  await expect(def).toContainText("built-in");
  await expect(def).toContainText("ships with pentmax");
  await expect(def.getByRole("button", { name: "Delete" })).toBeDisabled();

  // Its package downloads as an attachment.
  const href = (await def.getByRole("link", { name: "Download" }).getAttribute("href")) ?? "";
  const res = await page.request.get(href);
  expect(res.status()).toBe(200);
  expect(res.headers()["content-type"]).toBe("application/zip");
  expect(res.headers()["content-disposition"]).toContain('attachment; filename="default-v1.zip"');
  expect(res.headers()["content-security-policy"]).toMatch(/^sandbox;/);
  const builtin = unzip(await res.body());
  const en = builtin["i18n/en.json"];
  expect(en).toBeDefined();
  expect(builtin["main.typ"]?.toString("utf8")).toContain("pentmax/i18n.typ");

  // A package that passes data to eval is refused with the place named.
  const name = `e2e-${String(Date.now())}`;
  const upload = page.getByLabel("Upload new template");
  const evil = derived(name, en ?? Buffer.from("{}"), "Hello {name}", '#let data = json("data.json")\n#eval(data.engagement.name)\n');
  await upload.setInputFiles({ name: "evil.zip", mimeType: "application/zip", buffer: evil });
  const alert = page.getByRole("alert");
  await expect(alert).toContainText("The template is not valid");
  await expect(alert.getByRole("list", { name: "Problems" })).toContainText("main.typ:2");

  // A derived template uploads; the same package again is a duplicate.
  const v1 = derived(name, en ?? Buffer.from("{}"), "Hello {name}");
  await upload.setInputFiles({ name: "v1.zip", mimeType: "application/zip", buffer: v1 });
  await expect(page.getByRole("status").filter({ hasText: "was uploaded" })).toHaveText(`${name} version 1 was uploaded.`);
  const card = page.getByRole("region", { name: `Template ${name}` });
  await expect(card).toContainText(`E2E ${name}`);
  await card.getByLabel(`Upload new version of ${name}`).setInputFiles({ name: "v1.zip", mimeType: "application/zip", buffer: v1 });
  await expect(alert).toHaveText("The package is identical to version 1.");

  // A second version; the stored package of version 1 is the canonical
  // form of the uploaded files.
  await card
    .getByLabel(`Upload new version of ${name}`)
    .setInputFiles({ name: "v2.zip", mimeType: "application/zip", buffer: derived(name, en ?? Buffer.from("{}"), "Hi {name}") });
  await expect(page.getByRole("status").filter({ hasText: "was uploaded" })).toHaveText(`${name} version 2 was uploaded.`);
  const listed = (await listTemplates(page)).items.find((t) => t.name === name);
  expect(listed?.versions.map((v) => v.number)).toEqual([2, 1]);
  const back = await page.request.get(`/api/internal/report-templates/${listed?.id ?? ""}/versions/${listed?.versions[1]?.id ?? ""}/content`);
  const files = unzip(await back.body());
  const sha = (b: Buffer | undefined) => createHash("sha256").update(b ?? Buffer.alloc(0)).digest("hex");
  expect(sha(files["main.typ"])).toBe(sha(unzip(v1)["main.typ"]));
  expect(Object.keys(files).sort()).toEqual(["i18n/en.json", "main.typ", "template.json"]);

  // Delete version 2 after confirmation; version 1 stays.
  await card.getByRole("button", { name: `Delete ${name} version 2` }).click();
  await card.getByRole("group", { name: `Delete ${name} version 2?` }).getByRole("button", { name: "Yes, delete" }).click();
  await expect(page.getByRole("status").filter({ hasText: "was deleted" })).toHaveText(`${name} version 2 was deleted.`);
  await expect(card.getByRole("listitem", { name: `${name} version 1` })).toBeVisible();
  await expect(card.getByRole("listitem", { name: `${name} version 2` })).toHaveCount(0);
});

// The built-in templates carry the built-in reference
// document, the starting point of a template's own; and the DOCX preview of
// both kinds downloads a DOCX with its styles and static table of contents.
test("admins preview the DOCX of both built-in templates", async ({ page }) => {
  await signInInternal(page, admin);
  await page.getByRole("link", { name: "Report templates" }).click();
  for (const [name, kindText] of [
    ["default", "Sample web application test"],
    ["retest", "Retest report"],
  ] as const) {
    const card = page.getByRole("region", { name: `Template ${name}` });
    const row = card.getByRole("listitem").first();
    const label = (await row.getAttribute("aria-label")) ?? "";

    const href = (await card.getByRole("link", { name: "Download" }).first().getAttribute("href")) ?? "";
    const reference = unzip(await (await page.request.get(href)).body())["docx/reference.docx"];
    expect(reference, `${name} ships the reference document`).toBeDefined();
    expect(Object.keys(unzip(reference ?? Buffer.alloc(0)))).toContain("word/styles.xml");

    const download = page.waitForEvent("download");
    await row.getByRole("button", { name: `Preview DOCX of ${label}` }).click();
    const file = await download;
    expect(file.suggestedFilename()).toMatch(new RegExp(`^${name}-v\\d+-preview-en\\.docx$`));
    await expect(page.getByRole("status").filter({ hasText: "preview" })).toHaveText(`The DOCX preview of ${label} was downloaded.`);
    const parts = unzip(await readFile(await file.path()));
    const doc = parts["word/document.xml"]?.toString("utf8") ?? "";
    expect(doc).toContain(kindText);
    expect(doc).toContain('w:val="PentmaxContentsTitle"');
    expect(doc).toMatch(/<w:hyperlink w:anchor="/);
    expect(parts["word/styles.xml"]?.toString("utf8")).toContain('w:styleId="PentmaxSeverityHigh"');
    expect(Object.keys(parts).some((p) => /vbaProject|activeX|embeddings/i.test(p))).toBe(false);
  }
});

test("uploads are admin-only raw ZIP bodies", async ({ page, browser }) => {
  await signInInternal(page, admin);
  for (const contentType of ["text/plain", "application/x-www-form-urlencoded", "application/json"]) {
    const res = await page.request.post("/api/internal/report-templates", { headers: { "Content-Type": contentType }, data: "abc" });
    expect(res.status(), contentType).toBe(415);
  }
  const notZip = await page.request.post("/api/internal/report-templates", {
    headers: { "Content-Type": "application/octet-stream" },
    data: Buffer.from("not a zip"),
  });
  expect(notZip.status()).toBe(400);
  expect(((await notZip.json()) as { code: string }).code).toBe("template_invalid");

  const ctx = await browser.newContext();
  const p = await ctx.newPage();
  await signInInternal(p, pentester);
  // Pentesters list the templates to choose one for a report,
  // but cannot change them.
  expect((await p.request.get("/api/internal/report-templates")).status()).toBe(200);
  const up = await p.request.post("/api/internal/report-templates", {
    headers: { "Content-Type": "application/octet-stream" },
    data: Buffer.from("PK"),
  });
  expect(up.status()).toBe(404);
  await expect(p.getByRole("link", { name: "Report templates" })).toHaveCount(0);
  await ctx.close();
});
