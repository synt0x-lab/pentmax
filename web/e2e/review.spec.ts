// End-to-end review against the real binary and
// MySQL: an admin requires review; a pentester submits a finding and cannot
// approve it; the admin, who never changed it, approves it; the final
// finding is locked, comments stay open, and reopening needs a reason that
// lands on the timeline. review.required is organization-wide: the test
// turns it off again at the end, and playwright.config.ts keeps it apart from
// the spec that finalizes a finding without review.
import { expect, test, type Page } from "@playwright/test";
import { admin, pentester, signInInternal } from "./users";
import { showTab } from "./tabs";

async function setReview(page: Page, on: boolean) {
  const cur = (await (await page.request.get("/api/internal/settings")).json()) as { version: number; review_required: boolean };
  if (cur.review_required === on) {
    return;
  }
  const res = await page.request.put("/api/internal/settings", {
    data: { review_required: on },
    headers: { "If-Match": `"${String(cur.version)}"` },
  });
  expect(res.status()).toBe(200);
}

test("review separates author and approver and locks final findings", async ({ page, browser }) => {
  const stamp = String(Date.now());
  const adminCtx = await browser.newContext();
  const adminPage = await adminCtx.newPage();
  await signInInternal(adminPage, admin);
  try {
    const users = (await (await adminPage.request.get("/api/internal/users")).json()) as { users: { id: string; email: string }[] };
    const owner = users.users.find((u) => u.email === pentester.email)?.id ?? "";
    const c = await adminPage.request.post("/api/internal/clients", { data: { name: `Review client ${stamp}` } });
    const created = await adminPage.request.post("/api/internal/engagements", {
      data: { client_id: ((await c.json()) as { id: string }).id, name: `Review ${stamp}`, owner_id: owner },
    });
    expect(created.status()).toBe(201);
    const g = (await created.json()) as { id: string; name: string };

    // The admin requires review on the settings page.
    await adminPage.getByRole("link", { name: "Settings" }).click();
    const settings = adminPage.getByRole("region", { name: "Finding review" });
    await expect(settings.getByRole("heading", { name: "Finding review" })).toBeVisible();
    const require = settings.getByRole("button", { name: "Require review" });
    if (await require.isVisible()) {
      await require.click();
      await expect(settings.getByRole("status")).toContainText("Review is now required");
    }
    await expect(settings.getByRole("button", { name: "Stop requiring review" })).toBeVisible();

    // The pentester writes and submits a finding.
    await signInInternal(page, pentester);
    const title = `Review ${stamp}`;
    const f = await page.request.post(`/api/internal/engagements/${g.id}/findings`, { data: { title, severity: "medium" } });
    expect(f.status()).toBe(201);
    await page.getByRole("link", { name: "Engagements" }).click();
    await page.getByRole("button", { name: `Open ${g.name}` }).click();
    const findings = page.getByRole("region", { name: g.name }).getByRole("region", { name: "Findings" });
    await showTab(page, "Findings");
    await findings.getByRole("button", { name: title }).click();
    const article = findings.getByRole("article", { name: title });
    await article.getByRole("button", { name: "Submit for review" }).click();
    await expect(findings.getByRole("status").first()).toContainText("was submitted for review");
    await expect(article.getByRole("button", { name: "Approve" })).toBeDisabled();
    await expect(article.getByRole("button", { name: "Edit" })).toHaveCount(0);

    // Through the API too, the author cannot approve.
    const fid = ((await f.json()) as { id: string }).id;
    const current = (await (await page.request.get(`/api/internal/engagements/${g.id}/findings/${fid}`)).json()) as { version: number };
    const self = await page.request.post(`/api/internal/engagements/${g.id}/findings/${fid}/status`, {
      data: { action: "approve" },
      headers: { "If-Match": `"${String(current.version)}"` },
    });
    expect(self.status()).toBe(409);
    expect(((await self.json()) as { code: string }).code).toBe("approver_is_editor");

    // The admin approves.
    await adminPage.getByRole("link", { name: "Engagements" }).click();
    await adminPage.getByRole("button", { name: `Open ${g.name}` }).click();
    const adminFindings = adminPage.getByRole("region", { name: g.name }).getByRole("region", { name: "Findings" });
    await showTab(adminPage, "Findings");
    await adminFindings.getByRole("button", { name: title }).click();
    const adminArticle = adminFindings.getByRole("article", { name: title });
    await adminArticle.getByRole("button", { name: "Approve" }).click();
    await expect(adminFindings.getByRole("status").first()).toContainText("was approved and is final");
    await expect(adminArticle.getByText("Final · approved")).toBeVisible();

    // The pentester comments on the locked finding, then reopens it.
    await page.reload();
    await page.getByRole("button", { name: `Open ${g.name}` }).click();
    await showTab(page, "Findings");
    await findings.getByRole("button", { name: title }).click();
    await expect(article.getByText("Final · approved")).toBeVisible();
    await expect(article.getByRole("button", { name: "Delete" })).toHaveCount(0);
    await expect(article.getByText("Add evidence")).toHaveCount(0);
    const comment = article.getByRole("form", { name: "New comment" });
    await comment.getByLabel(/Comment/).fill("The client asked for a **retest** <script>window.__xss=1</script>");
    await comment.getByRole("button", { name: "Add comment" }).click();
    const list = article.getByRole("list", { name: "Comments" });
    await expect(list).toContainText("retest");
    await expect(list.locator("script")).toHaveCount(0);

    await article.getByRole("button", { name: "Reopen" }).click();
    const reopen = article.getByRole("form", { name: "Reopen the finding" });
    await reopen.getByLabel(/Why is the finding reopened/).fill("A second parameter is injectable");
    await reopen.getByRole("button", { name: "Reopen" }).click();
    await expect(findings.getByRole("status").first()).toContainText("reopened as a draft");
    await expect(article.getByRole("button", { name: "Edit" })).toBeVisible();

    const timeline = await page.request.get(`/api/internal/engagements/${g.id}/timeline`);
    const events = (await timeline.json()) as { items: { kind: string; reason: string }[] };
    expect(events.items[0]).toMatchObject({ kind: "finding_reopen", reason: "A second parameter is injectable" });
    expect(await page.evaluate(() => (window as unknown as { __xss?: number }).__xss)).toBeUndefined();
  } finally {
    await setReview(adminPage, false);
    await adminCtx.close();
  }
});
