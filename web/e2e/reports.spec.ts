// End-to-end reports against the real binary, MySQL, the
// job worker and a renderer with the pinned Typst (scripts/e2eserver): a
// pentester writes the management summary and asks for a report version,
// which renders in the background into a PDF; the report language is then
// fixed; the admin finalizes the version, acknowledging its warning, and
// the final version can no longer be deleted. Without Typst the server has
// no renderer, and the test stops after checking that the page says so.
import { createHash } from "node:crypto";
import { expect, test } from "@playwright/test";
import { admin, pentester, signInInternal } from "./users";
import { showTab } from "./tabs";

test("a report version renders, downloads and is finalized", async ({ page, browser }) => {
  test.setTimeout(180_000);
  const stamp = String(Date.now());
  const adminCtx = await browser.newContext();
  const adminPage = await adminCtx.newPage();
  await signInInternal(adminPage, admin);
  try {
    const users = (await (await adminPage.request.get("/api/internal/users")).json()) as { users: { id: string; email: string }[] };
    const owner = users.users.find((u) => u.email === pentester.email)?.id ?? "";
    const c = await adminPage.request.post("/api/internal/clients", { data: { name: `Report client ${stamp}` } });
    const created = await adminPage.request.post("/api/internal/engagements", {
      data: { client_id: ((await c.json()) as { id: string }).id, name: `Report ${stamp}`, owner_id: owner },
    });
    expect(created.status()).toBe(201);
    const g = (await created.json()) as { id: string; name: string };
    const f = await adminPage.request.post(`/api/internal/engagements/${g.id}/findings`, {
      data: { title: `Stored XSS ${stamp}`, severity: "high", description: "In the *comments*." },
    });
    expect(f.status()).toBe(201);

    // The pentester writes the summary; markup in it stays text.
    await signInInternal(page, pentester);
    await page.getByRole("link", { name: "Engagements" }).click();
    await page.getByRole("button", { name: `Open ${g.name}` }).click();
    const report = page.getByRole("region", { name: g.name }).getByRole("region", { name: "Report" });
    await showTab(page, "Report");
    await report.getByRole("button", { name: "Write summary" }).click();
    await report.getByRole("textbox", { name: "Summary" }).fill("The application is **mostly** sound. <script>alert(1)</script>");
    await report.getByRole("button", { name: "Save summary" }).click();
    await expect(report.getByRole("status")).toHaveText("The summary was saved.");
    const summary = report.getByLabel("Management summary");
    await expect(summary).toContainText("The application is mostly sound.");
    await expect(summary.locator("strong")).toHaveText("mostly");
    await expect(summary.locator("script")).toHaveCount(0);

    const list = (await (await page.request.get(`/api/internal/engagements/${g.id}/reports`)).json()) as { renderer_available: boolean };
    if (!list.renderer_available) {
      await expect(report.getByText(/No renderer is configured/)).toBeVisible();
      test.skip(true, "no Typst: the e2e server runs without a renderer");
      return;
    }

    // A version renders in the background.
    const form = report.getByRole("form", { name: "New report version" });
    await expect(form.getByRole("combobox", { name: "Template" })).toContainText("default");
    // Drafts are left out by default; this version includes the draft finding.
    const finalOnly = form.getByRole("checkbox", { name: /Only final findings/ });
    await expect(finalOnly).toBeChecked();
    await finalOnly.uncheck();
    await form.getByRole("checkbox", { name: /Show the CWE/ }).check();
    await form.getByRole("button", { name: "Make report version" }).click();
    await expect(report.getByRole("status").filter({ hasText: "Version 1" })).toHaveText("Version 1 is being rendered.");
    const v1 = report.getByRole("listitem", { name: "Report version 1" });
    const download = v1.getByRole("link", { name: "Download PDF" });
    await expect(download).toBeVisible({ timeout: 120_000 });
    await expect(v1.getByText("Ready")).toBeVisible();
    await expect(v1).toContainText("1 finding");
    await expect(v1).toContainText("with CWE");

    // The PDF is an attachment whose hash the page shows.
    const res = await page.request.get((await download.getAttribute("href")) ?? "");
    expect(res.status()).toBe(200);
    expect(res.headers()["content-type"]).toBe("application/pdf");
    expect(res.headers()["content-disposition"]).toContain('attachment; filename="report-v1-en.pdf"');
    const pdf = await res.body();
    expect(pdf.subarray(0, 5).toString("latin1")).toBe("%PDF-");
    await expect(v1).toContainText(`SHA-256 ${createHash("sha256").update(pdf).digest("hex")}`);

    // The report language is fixed now.
    const current = (await (await adminPage.request.get(`/api/internal/engagements/${g.id}`)).json()) as {
      version: number;
      name: string;
      description: string;
    };
    const locale = await adminPage.request.put(`/api/internal/engagements/${g.id}`, {
      data: { name: current.name, description: current.description, report_locale: "de", owner_id: owner },
      headers: { "If-Match": `"${String(current.version)}"` },
    });
    expect(locale.status()).toBe(409);
    expect(((await locale.json()) as { code: string }).code).toBe("report_locale_locked");

    // The admin finalizes it (or approves it, if another test requires
    // review), acknowledging the draft finding.
    await adminPage.getByRole("link", { name: "Engagements" }).click();
    await adminPage.getByRole("button", { name: `Open ${g.name}` }).click();
    const adminReport = adminPage.getByRole("region", { name: g.name }).getByRole("region", { name: "Report" });
    await showTab(adminPage, "Report");
    const adminV1 = adminReport.getByRole("listitem", { name: "Report version 1" });
    await adminV1.getByRole("button", { name: /finalize/i }).click();
    const warnings = adminV1.getByRole("form", { name: "Warnings for version 1" });
    await warnings.getByRole("checkbox", { name: /report\.findings_not_final/ }).check();
    await warnings.getByLabel(/Reason/).fill("The draft is an informational note");
    await warnings.getByRole("button", { name: "Continue despite the warnings" }).click();
    await expect(adminReport.getByRole("status").filter({ hasText: "Version 1" })).toHaveText("Version 1 is final.");
    await expect(adminV1.getByText(/^Final/)).toBeVisible();
    await expect(adminV1.getByRole("button", { name: "Delete version 1" })).toHaveCount(0);
    const timeline = adminPage.getByRole("region", { name: g.name }).getByRole("list", { name: "Timeline" });
    await showTab(adminPage, "Overview");
    await expect(timeline).toContainText("Report version 1 was finalized");
    await expect(timeline).toContainText("The draft is an informational note");

    // A final version stays, through the API too.
    const versions = (await (await page.request.get(`/api/internal/engagements/${g.id}/reports`)).json()) as { items: { id: string }[] };
    const del = await page.request.delete(`/api/internal/engagements/${g.id}/reports/${versions.items[0]?.id ?? ""}`);
    expect(del.status()).toBe(409);
    expect(((await del.json()) as { code: string }).code).toBe("report_final");
  } finally {
    await adminCtx.close();
  }
});
