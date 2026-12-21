// End-to-end engagement lifecycle against the real binary
// and MySQL: the team moves an engagement, acknowledging the warnings with a
// reason; the timeline shows it; an admin cancels and purges it, and the
// former team no longer sees the tombstone.
import { expect, test } from "@playwright/test";
import { reauthenticateWithKey, seededKey } from "./keys";
import { admin, pentester, signInInternal } from "./users";
import { showTab } from "./tabs";

async function streamText(stream: NodeJS.ReadableStream): Promise<string> {
  const chunks: Buffer[] = [];
  for await (const chunk of stream) {
    chunks.push(typeof chunk === "string" ? Buffer.from(chunk) : chunk);
  }
  return Buffer.concat(chunks).toString("utf8");
}

test("the team moves an engagement, an admin purges it", async ({ page, browser }) => {
  const stamp = String(Date.now());
  const adminCtx = await browser.newContext();
  const adminPage = await adminCtx.newPage();
  await signInInternal(adminPage, admin);
  const users = (await (await adminPage.request.get("/api/internal/users")).json()) as {
    users: { id: string; email: string }[];
  };
  const owner = users.users.find((u) => u.email === pentester.email)?.id ?? "";
  const c = await adminPage.request.post("/api/internal/clients", { data: { name: `Lifecycle client ${stamp}` } });
  expect(c.status()).toBe(201);
  const clientId = ((await c.json()) as { id: string }).id;
  const created = await adminPage.request.post("/api/internal/engagements", {
    data: { client_id: clientId, name: `Lifecycle ${stamp}`, owner_id: owner },
  });
  expect(created.status()).toBe(201);
  const g = (await created.json()) as { id: string; name: string };

  // The team: Draft → Scoping → Ready, the latter with warnings.
  await signInInternal(page, pentester);
  await page.getByRole("link", { name: "Engagements" }).click();
  await page.getByRole("button", { name: `Open ${g.name}` }).click();
  const detail = page.getByRole("region", { name: g.name });
  const lifecycle = detail.getByRole("region", { name: "Lifecycle" });
  await showTab(page, "Overview");
  await expect(lifecycle).toContainText("Draft");
  await lifecycle.getByRole("button", { name: "Move to Scoping" }).click();
  await expect(lifecycle.getByRole("status")).toHaveText("The engagement is now in Scoping.");

  await lifecycle.getByRole("button", { name: "Move to Ready" }).click();
  const ack = lifecycle.getByRole("form", { name: "Warnings for Ready" });
  await ack.getByRole("checkbox", { name: /scope\.empty/ }).check();
  await ack.getByRole("checkbox", { name: /testing_window\.missing/ }).check();
  await ack.getByLabel(/Reason/).fill("Kick-off call fixes scope and window");
  await ack.getByRole("button", { name: "Continue despite the warnings" }).click();
  await expect(lifecycle.getByRole("status")).toHaveText("The engagement is now in Ready.");
  const timeline = lifecycle.getByRole("list", { name: "Timeline" });
  await expect(timeline).toContainText("Scoping → Ready");
  await expect(timeline).toContainText("Kick-off call fixes scope and window");
  // Not a draft any more: no deletion.
  await expect(detail.getByRole("button", { name: "Delete engagement" })).toHaveCount(0);
  await lifecycle.getByRole("button", { name: "Cancel engagement" }).click();
  await expect(lifecycle.getByRole("status")).toHaveText("The engagement is now in Cancelled.");

  // The admin purges it; the re-authentication may be asked for.
  await adminPage.getByRole("link", { name: "Engagements" }).click();
  await adminPage.getByRole("button", { name: `Open ${g.name}` }).click();
  const adminDetail = adminPage.getByRole("region", { name: g.name });
  const purge = adminDetail.getByRole("form", { name: "Purge engagement" });
  await purge.getByLabel(/Type the engagement name/).fill(g.name);
  await purge.getByRole("button", { name: "Purge permanently" }).click();
  const dialog = adminPage.getByRole("dialog");
  const purged = adminDetail.getByText(/Purged by/);
  await expect(dialog.or(purged)).toBeVisible();
  if (await dialog.isVisible()) {
    await reauthenticateWithKey(adminPage, admin.password, seededKey(admin.email));
  }
  await expect(purged).toBeVisible();
  // The purge report: the timeline events went, no files.
  await expect(adminDetail).toContainText(/Deleted \d+ timeline events/);
  await expect(adminDetail).toContainText("No stored files.");
  // The admin settings list it among the recent purges.
  await adminPage.getByRole("link", { name: "Settings" }).click();
  const retention = adminPage.getByRole("region", { name: "Retention" });
  await expect(retention).toContainText("purged automatically 180 days after");
  await expect(retention.getByRole("list", { name: "Recent purges" })).toContainText(g.name);
  // The audit anchor: the purge's events are in the chain, so
  // the downloaded file records a position and its hash.
  const anchorSection = adminPage.getByRole("region", { name: "Audit anchor" });
  const downloading = adminPage.waitForEvent("download");
  await anchorSection.getByRole("button", { name: "Download anchor" }).click();
  const download = await downloading;
  expect(download.suggestedFilename()).toMatch(/^pentmax-audit-anchor-\d+-\d{8}\.json$/);
  const anchorFile = JSON.parse(await streamText(await download.createReadStream())) as { format: string; seq: number; hash: string };
  expect(anchorFile.format).toBe("pentmax-audit-anchor/1");
  expect(anchorFile.seq).toBeGreaterThan(0);
  expect(anchorFile.hash).toMatch(/^[0-9a-f]{64}$/);
  await expect(anchorSection.getByRole("status")).toContainText(`event ${String(anchorFile.seq)}`);
  // Disk space: the e2e stack uses the volume backend.
  const disk = adminPage.getByRole("region", { name: "Disk" });
  await expect(disk.getByRole("list", { name: "File systems" })).toContainText(/Stored files \(volume\).*free of/s);
  await expect(disk).toContainText(/of which the audit log/);
  // Backups: none recorded on a fresh installation, which is
  // younger than backup.max_age, so no warning.
  const backups = adminPage.getByRole("region", { name: "Backups" });
  await expect(backups).toContainText("No backup has been recorded yet.");
  await expect(backups.getByRole("status")).toHaveCount(0);
  await adminCtx.close();

  // The former team: the tombstone and its contents do not exist.
  const base = `/api/internal/engagements/${g.id}`;
  expect((await page.request.get(base)).status()).toBe(404);
  expect((await page.request.get(`${base}/timeline`)).status()).toBe(404);
});
