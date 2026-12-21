// End-to-end DOCX export against the real binary, MySQL, the
// job worker and a renderer with the pinned Typst and Pandoc
// (scripts/e2eserver): a version asked for with a DOCX renders both
// documents from the same data, and both download as attachments whose
// hashes the page shows. Without a renderer, or one without Pandoc, the test
// is skipped (CI requires both).
import { createHash } from "node:crypto";
import { expect, test } from "@playwright/test";
import { admin, signInInternal } from "./users";
import { showTab } from "./tabs";

test("a report version with a DOCX renders and downloads both documents", async ({ page }) => {
  test.setTimeout(240_000);
  const stamp = String(Date.now());
  await signInInternal(page, admin);
  const renderer = (await (await page.request.get("/api/internal/system/renderer")).json()) as {
    configured: boolean;
    pandoc_version?: string;
  };
  test.skip(!renderer.configured || (renderer.pandoc_version ?? "") === "", "no renderer with Pandoc in the e2e server");

  const users = (await (await page.request.get("/api/internal/users")).json()) as { users: { id: string; email: string }[] };
  const owner = users.users.find((u) => u.email === admin.email)?.id ?? "";
  const c = await page.request.post("/api/internal/clients", { data: { name: `DOCX client ${stamp}` } });
  const created = await page.request.post("/api/internal/engagements", {
    data: { client_id: ((await c.json()) as { id: string }).id, name: `DOCX ${stamp}`, owner_id: owner },
  });
  expect(created.status()).toBe(201);
  const g = (await created.json()) as { id: string; name: string };
  const f = await page.request.post(`/api/internal/engagements/${g.id}/findings`, {
    data: { title: `Open redirect ${stamp}`, severity: "medium", description: "Via the `next` parameter." },
  });
  expect(f.status()).toBe(201);

  await page.getByRole("link", { name: "Engagements" }).click();
  await page.getByRole("button", { name: `Open ${g.name}` }).click();
  const report = page.getByRole("region", { name: g.name }).getByRole("region", { name: "Report" });
  await showTab(page, "Report");
  const form = report.getByRole("form", { name: "New report version" });
  await form.getByRole("checkbox", { name: /Also make a DOCX/ }).check();
  // The documents include the draft finding.
  await form.getByRole("checkbox", { name: /Only final findings/ }).uncheck();
  await form.getByRole("button", { name: "Make report version" }).click();
  await expect(report.getByRole("status").filter({ hasText: "Version 1" })).toHaveText("Version 1 is being rendered.");
  const v1 = report.getByRole("listitem", { name: "Report version 1" });
  const docxLink = v1.getByRole("link", { name: "Download DOCX" });
  await expect(docxLink).toBeVisible({ timeout: 180_000 });
  await expect(v1).toContainText("with DOCX");

  // The DOCX is an attachment, a ZIP package, with the hash the page shows.
  const res = await page.request.get((await docxLink.getAttribute("href")) ?? "");
  expect(res.status()).toBe(200);
  expect(res.headers()["content-type"]).toBe("application/vnd.openxmlformats-officedocument.wordprocessingml.document");
  expect(res.headers()["content-disposition"]).toContain('attachment; filename="report-v1-en.docx"');
  const docx = await res.body();
  expect(docx.subarray(0, 2).toString("latin1")).toBe("PK");
  const sum = createHash("sha256").update(docx).digest("hex");
  await expect(v1).toContainText(`SHA-256 ${sum}`);
  expect(res.headers()["repr-digest"]).toBe(`sha-256=:${createHash("sha256").update(docx).digest("base64")}:`);

  // The PDF of the same version downloads as before.
  const pdf = await page.request.get((await v1.getByRole("link", { name: "Download PDF" }).getAttribute("href")) ?? "");
  expect(pdf.status()).toBe(200);
  expect((await pdf.body()).subarray(0, 5).toString("latin1")).toBe("%PDF-");

  // Both downloads are recorded, with their format.
  const versions = (await (await page.request.get(`/api/internal/engagements/${g.id}/reports`)).json()) as { items: { id: string }[] };
  const downloads = (await (
    await page.request.get(`/api/internal/engagements/${g.id}/reports/${versions.items[0]?.id ?? ""}/downloads`)
  ).json()) as { downloads: { format: string; sha256: string }[] };
  expect(downloads.downloads.map((d) => d.format).sort()).toEqual(["docx", "pdf"]);
  expect(downloads.downloads.find((d) => d.format === "docx")?.sha256).toBe(sum);
});
