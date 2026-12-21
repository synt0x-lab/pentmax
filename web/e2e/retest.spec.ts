// End-to-end retest round against the real binary, MySQL,
// the job worker and the renderer: the client requests a retest of a
// published finding in the portal, the pentester starts the round (the
// engagement moves into Retest, the finding into retest_pending), records
// the result and completes the round, and the client sees the result and
// the new status. The pentester then makes a retest report of the round
// that names the published report by its SHA-256, and the
// client finds it in the portal. Without Typst the server has no renderer,
// and the test is skipped.
import { expect, test, type APIRequestContext } from "@playwright/test";
import { totp } from "./totp";
import { admin, pentester, signInInternal } from "./users";
import { showTab } from "./tabs";

const password = "amber falcon reads 41 maps";

/** Moves an engagement to a state, acknowledging whatever it warns about. */
async function move(request: APIRequestContext, eid: string, to: string) {
  const current = (await (await request.get(`/api/internal/engagements/${eid}`)).json()) as { version: number };
  const headers = { "If-Match": `"${String(current.version)}"` };
  let res = await request.post(`/api/internal/engagements/${eid}/transitions`, { data: { to }, headers });
  if (res.status() === 409) {
    const p = (await res.json()) as { code: string; warnings?: string[] };
    expect(p.code).toBe("preconditions_unmet");
    res = await request.post(`/api/internal/engagements/${eid}/transitions`, {
      data: { to, acknowledge: p.warnings ?? [], reason: "End-to-end test fixture" },
      headers,
    });
  }
  expect(res.status(), await res.text()).toBe(200);
}

test("the client requests a retest and sees the result once the team completes it", async ({ page, browser }) => {
  test.setTimeout(180_000);
  const stamp = String(Date.now());
  const adminCtx = await browser.newContext();
  const adminPage = await adminCtx.newPage();
  const portalCtx = await browser.newContext();
  const portal = await portalCtx.newPage();
  await signInInternal(adminPage, admin);
  try {
    const users = (await (await adminPage.request.get("/api/internal/users")).json()) as { users: { id: string; email: string }[] };
    const owner = users.users.find((u) => u.email === pentester.email)?.id ?? "";
    const client = (await (await adminPage.request.post("/api/internal/clients", { data: { name: `Retest Co ${stamp}` } })).json()) as {
      id: string;
    };
    const contact = await adminPage.request.post(`/api/internal/clients/${client.id}/contacts`, {
      data: { name: "Rhea Client", email: `rhea-${stamp}@retest-co.test` },
    });
    expect(contact.status()).toBe(201);
    const kid = ((await contact.json()) as { id: string }).id;
    const name = `Retest ${stamp}`;
    const created = await adminPage.request.post("/api/internal/engagements", { data: { client_id: client.id, name, owner_id: owner } });
    expect(created.status()).toBe(201);
    const eid = ((await created.json()) as { id: string }).id;

    // A finding in a published report version; the engagement is delivered.
    await signInInternal(page, pentester);
    const title = `Open redirect ${stamp}`;
    const f = await page.request.post(`/api/internal/engagements/${eid}/findings`, { data: { title, severity: "medium" } });
    expect(f.status()).toBe(201);
    // The finding is a draft: the version includes it on purpose.
    const asked = await page.request.post(`/api/internal/engagements/${eid}/reports`, {
      data: { template_version_id: await builtinTemplate(page.request), final_findings_only: false },
    });
    if (asked.status() === 503) {
      test.skip(true, "no Typst: the e2e server runs without a renderer");
      return;
    }
    expect(asked.status(), await asked.text()).toBe(202);
    const rid = ((await asked.json()) as { id: string }).id;
    let version = 0;
    await expect
      .poll(
        async () => {
          const v = (await (await page.request.get(`/api/internal/engagements/${eid}/reports/${rid}`)).json()) as {
            status: string;
            version: number;
          };
          version = v.version;
          return v.status;
        },
        { timeout: 120_000 },
      )
      .toBe("ready");
    const final = await adminPage.request.post(`/api/internal/engagements/${eid}/reports/${rid}/finalize`, {
      data: { acknowledge: ["report.findings_not_final"], reason: "End-to-end test fixture" },
      headers: { "If-Match": `"${String(version)}"` },
    });
    expect(final.status(), await final.text()).toBe(200);
    for (const to of ["scoping", "ready", "testing", "reporting"]) {
      await move(adminPage.request, eid, to);
    }
    const published = await adminPage.request.post(`/api/internal/engagements/${eid}/reports/${rid}/publish`);
    expect(published.status(), await published.text()).toBe(200);
    await move(adminPage.request, eid, "delivered");

    // The contact gets portal access and requests a retest of the finding.
    const invitation = await adminPage.request.post(`/api/internal/clients/${client.id}/contacts/${kid}/invitation`);
    expect(invitation.status(), await invitation.text()).toBe(201);
    const token = ((await invitation.json()) as { token: string }).token;
    await portal.goto(`/portal/invite#${token}`);
    await portal.getByLabel(/^Password/).fill(password);
    await portal.getByLabel("Repeat password").fill(password);
    await portal.getByRole("button", { name: "Create account" }).click();
    await portal.getByRole("button", { name: "Set up an authenticator app" }).click();
    const setupKey = (await portal.getByLabel("Setup key").textContent()) ?? "";
    await portal.getByLabel("Code from the app").fill(totp(setupKey));
    await portal.getByRole("button", { name: "Confirm" }).click();
    await portal.getByRole("button", { name: "I have saved my recovery codes" }).click();
    await portal.getByRole("link", { name }).click();
    const portalRetests = portal.getByRole("region", { name: "Retests" });
    await portalRetests.getByRole("button", { name: "Request a retest" }).click();
    const request = portalRetests.getByRole("form", { name: "Request a retest" });
    await request.getByRole("checkbox", { name: new RegExp(title) }).check();
    await request.getByRole("textbox").fill("Fixed in release 3.1.");
    await request.getByRole("button", { name: "Request the retest" }).click();
    await expect(portalRetests.getByRole("status")).toContainText("The retest was requested");
    await expect(portalRetests.getByRole("listitem", { name: "Retest 1" })).toContainText("waiting for the testing team");

    // The engagement moves into Remediation; the pentester starts the round,
    // records the result and completes it.
    await move(adminPage.request, eid, "remediation");
    await page.getByRole("link", { name: "Engagements" }).click();
    await page.getByRole("button", { name: `Open ${name}` }).click();
    const retests = page.getByRole("region", { name }).getByRole("region", { name: "Retests" });
    await showTab(page, "Retests");
    await expect(retests).toContainText("Rhea Client (client, portal)");
    await expect(retests).toContainText("Fixed in release 3.1.");
    await retests.getByRole("button", { name: "Show round 1" }).click();
    await retests.getByRole("button", { name: "Start the retest" }).click();
    // Moving into Retest warns (the finding is a draft): acknowledge it.
    const warnings = retests.getByRole("form", { name: "Warnings for starting the retest" });
    await expect(warnings.getByRole("checkbox", { name: /testing_window\.missing/ })).toBeVisible();
    for (const box of await warnings.getByRole("checkbox").all()) {
      await box.check();
    }
    await warnings.getByRole("textbox").fill("Agreed with the client.");
    await warnings.getByRole("button", { name: "Continue despite the warnings" }).click();
    await expect(retests.getByRole("status")).toContainText("The round was started");
    await retests.getByRole("button", { name: "Record the result of #1" }).click();
    const result = retests.getByRole("form", { name: "Result of #1" });
    await result.getByRole("radio", { name: "Resolved", exact: true }).check();
    await result.getByRole("textbox").fill("The redirect target is now validated.");
    await result.getByRole("button", { name: "Save result" }).click();
    await expect(retests.getByText("The result was saved.")).toBeVisible();
    await retests.getByRole("button", { name: "Complete the round" }).click();
    await expect(retests.getByText(/The round was completed/)).toBeVisible();

    // The client sees the result and the new status, not the internal note.
    await portal.reload();
    const round = portalRetests.getByRole("listitem", { name: "Retest 1" });
    await expect(round).toContainText("Completed");
    await expect(round).toContainText("Resolved");
    await expect(round).not.toContainText("validated");
    const finding = portal.getByRole("region", { name: "Findings and remediation" }).getByRole("listitem", { name: "Finding 1" });
    await expect(finding).toContainText("Resolved");

    // A retest report of the round: the form offers the
    // completed round and the published report version 1 as the original.
    const report = page.getByRole("region", { name }).getByRole("region", { name: "Report" });
    await showTab(page, "Report");
    const form = report.getByRole("form", { name: "New report version" });
    await form.getByRole("radio", { name: "Retest report" }).check();
    await expect(form.getByRole("combobox", { name: "Retest round" })).toHaveValue(/.+/);
    await expect(form.getByRole("combobox", { name: "Original report version" }).getByRole("option")).toHaveText(["Version 1 (published)"]);
    await form.getByRole("button", { name: "Make retest report version" }).click();
    await expect(report.getByRole("status").filter({ hasText: "Version 2" })).toHaveText("Version 2 is being rendered.");
    const v2 = report.getByRole("listitem", { name: "Report version 2" });
    await expect(v2.getByText("Ready", { exact: true })).toBeVisible({ timeout: 120_000 });
    const original = (await (await page.request.get(`/api/internal/engagements/${eid}/reports/${rid}`)).json()) as { pdf_sha256: string };
    await expect(v2).toContainText("Retest report");
    await expect(v2).toContainText("round 1");
    await expect(v2).toContainText(`Refers to report version 1, PDF SHA-256 ${original.pdf_sha256}`);

    // Finalized by the admin and published, the client lists it with the
    // original's hash; the file name says what it is.
    const reports = (await (await adminPage.request.get(`/api/internal/engagements/${eid}/reports`)).json()) as {
      items: { id: string; number: number; version: number }[];
    };
    const retestReport = reports.items.find((v) => v.number === 2);
    expect(retestReport).toBeDefined();
    let fin = await adminPage.request.post(`/api/internal/engagements/${eid}/reports/${retestReport?.id ?? ""}/finalize`, {
      data: {},
      headers: { "If-Match": `"${String(retestReport?.version ?? 0)}"` },
    });
    if (fin.status() === 409) {
      const p = (await fin.json()) as { warnings?: string[] };
      fin = await adminPage.request.post(`/api/internal/engagements/${eid}/reports/${retestReport?.id ?? ""}/finalize`, {
        data: { acknowledge: p.warnings ?? [], reason: "End-to-end test fixture" },
        headers: { "If-Match": `"${String(retestReport?.version ?? 0)}"` },
      });
    }
    expect(fin.status(), await fin.text()).toBe(200);
    const pub = await adminPage.request.post(`/api/internal/engagements/${eid}/reports/${retestReport?.id ?? ""}/publish`);
    expect(pub.status(), await pub.text()).toBe(200);
    await portal.reload();
    const item = portal.getByRole("listitem", { name: "Retest report version 2" });
    await expect(item).toContainText("retest round 1");
    await expect(item).toContainText(`The results refer to report version 1, SHA-256 ${original.pdf_sha256}`);
    const res = await portal.request.get((await item.getByRole("link", { name: "Download PDF" }).getAttribute("href")) ?? "");
    expect(res.status()).toBe(200);
    expect(res.headers()["content-disposition"]).toContain('filename="retest-report-v2-en.pdf"');

    // The original stays published under the retest report: the page offers no withdrawal, and the server refuses one.
    const v1 = report.getByRole("listitem", { name: "Report version 1" });
    await page.reload();
    await page.getByRole("link", { name: "Engagements" }).click();
    await page.getByRole("button", { name: `Open ${name}` }).click();
    await showTab(page, "Report");
    await expect(v1).toContainText("Published retest reports refer to this version (version 2)");
    await expect(v1.getByRole("button", { name: "Withdraw from the client" })).toHaveCount(0);
    const refused = await adminPage.request.post(`/api/internal/engagements/${eid}/reports/${rid}/withdraw`, { data: { reason: "Test" } });
    expect(refused.status()).toBe(409);
    expect(((await refused.json()) as { code: string }).code).toBe("retest_reports_published");

    // A request left open when the engagement is closed is declined by the
    // closure, which warns about it first.
    await portal.reload();
    await portalRetests.getByRole("button", { name: "Request a retest" }).click();
    const again = portalRetests.getByRole("form", { name: "Request a retest" });
    await again.getByRole("checkbox", { name: new RegExp(title) }).check();
    await again.getByRole("button", { name: "Request the retest" }).click();
    await expect(portalRetests.getByRole("status")).toContainText("The retest was requested");
    const g = (await (await adminPage.request.get(`/api/internal/engagements/${eid}`)).json()) as { version: number };
    const closing = await adminPage.request.post(`/api/internal/engagements/${eid}/transitions`, {
      data: { to: "closed" },
      headers: { "If-Match": `"${String(g.version)}"` },
    });
    expect(closing.status()).toBe(409);
    expect(((await closing.json()) as { warnings: string[] }).warnings).toContain("retest.requested");
    await move(adminPage.request, eid, "closed");
    await portal.reload();
    await expect(portalRetests.getByRole("listitem", { name: "Retest 2" })).toContainText("Declined: the engagement was closed.");
  } finally {
    await portalCtx.close();
    await adminCtx.close();
  }
});

/** The built-in default template version. */
async function builtinTemplate(request: APIRequestContext): Promise<string> {
  const list = (await (await request.get("/api/internal/report-templates")).json()) as {
    items: { name: string; builtin: boolean; versions: { id: string }[] }[];
  };
  return list.items.find((t) => t.builtin && t.name === "default")?.versions[0]?.id ?? "";
}
