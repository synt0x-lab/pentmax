// End-to-end report delivery against the real binary,
// MySQL, the job worker and the renderer: a final report version is
// published to the client's portal, the client's portal user downloads it
// (the PDF's SHA-256 in Repr-Digest matches the one the page shows), the
// team sees the download, and a withdrawal takes it off the portal. Without
// Typst the server has no renderer, and the test is skipped.
import { createHash } from "node:crypto";
import { expect, test, type APIRequestContext } from "@playwright/test";
import { totp } from "./totp";
import { admin, pentester, signInInternal } from "./users";
import { showTab } from "./tabs";

const password = "copper heron sings 58 ballads";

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

test("a final report is published to the client, downloaded and withdrawn", async ({ page, browser }) => {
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
    const client = (await (await adminPage.request.post("/api/internal/clients", { data: { name: `Delivery Co ${stamp}` } })).json()) as {
      id: string;
    };
    const contact = await adminPage.request.post(`/api/internal/clients/${client.id}/contacts`, {
      data: { name: "Dana Client", email: `dana-${stamp}@delivery-co.test` },
    });
    expect(contact.status()).toBe(201);
    const kid = ((await contact.json()) as { id: string }).id;
    const name = `Delivery ${stamp}`;
    const created = await adminPage.request.post("/api/internal/engagements", { data: { client_id: client.id, name, owner_id: owner } });
    expect(created.status()).toBe(201);
    const eid = ((await created.json()) as { id: string }).id;

    // The pentester asks for a version; the admin finalizes it (another
    // user, in case review is required).
    await signInInternal(page, pentester);
    const asked = await page.request.post(`/api/internal/engagements/${eid}/reports`, {
      data: { template_version_id: await builtinTemplate(page.request) },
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
      data: {},
      headers: { "If-Match": `"${String(version)}"` },
    });
    expect(final.status(), await final.text()).toBe(200);
    for (const to of ["scoping", "ready", "testing", "reporting"]) {
      await move(adminPage.request, eid, to);
    }

    // The contact gets portal access; nothing is published yet.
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
    const portalReports = portal.getByRole("region", { name: "Reports" });
    await expect(portalReports.getByText("No report has been published yet.")).toBeVisible();
    const href = `/api/portal/engagements/${eid}/reports/${rid}/content`;
    expect((await portal.request.get(href)).status()).toBe(404);

    // The pentester publishes it.
    await page.getByRole("link", { name: "Engagements" }).click();
    await page.getByRole("button", { name: `Open ${name}` }).click();
    const report = page.getByRole("region", { name }).getByRole("region", { name: "Report" });
    await showTab(page, "Report");
    const v1 = report.getByRole("listitem", { name: "Report version 1" });
    await v1.getByRole("button", { name: "Publish to the client" }).click();
    await v1.getByRole("group", { name: "Publish version 1?" }).getByRole("button", { name: "Yes, publish" }).click();
    await expect(report.getByRole("status").filter({ hasText: "Version 1" })).toHaveText("Version 1 is published to the client's portal.");
    await expect(v1.getByText(/Published to the client's portal by Pete/)).toBeVisible();

    // The client downloads it; the digest matches the hash on the page.
    await portal.reload();
    const item = portalReports.getByRole("listitem", { name: "Report version 1" });
    await expect(item.getByText("Latest")).toBeVisible();
    const link = item.getByRole("link", { name: "Download PDF" });
    const res = await portal.request.get((await link.getAttribute("href")) ?? "");
    expect(res.status()).toBe(200);
    expect(res.headers()["content-disposition"]).toContain('attachment; filename="report-v1-en.pdf"');
    const pdf = await res.body();
    const sha = createHash("sha256").update(pdf);
    expect(res.headers()["repr-digest"]).toBe(`sha-256=:${sha.copy().digest("base64")}:`);
    await expect(item).toContainText(`SHA-256 ${sha.digest("hex")}`);
    await portal.reload();
    await expect(item.getByText("Downloaded once")).toBeVisible();

    // The team sees who downloaded it.
    await v1.getByRole("button", { name: "Show downloads" }).click();
    await expect(v1.getByRole("list", { name: "Downloads of version 1" })).toContainText("Dana Client · client portal");

    // A withdrawal takes it off the portal; the timeline keeps the reason.
    await v1.getByRole("button", { name: "Withdraw from the client" }).click();
    const withdraw = v1.getByRole("form", { name: "Withdraw version 1" });
    await withdraw.getByLabel(/Reason/).fill("Sent before the retest results");
    await withdraw.getByRole("button", { name: "Withdraw" }).click();
    await expect(report.getByRole("status").filter({ hasText: "Version 1" })).toHaveText("Version 1 was withdrawn from the client's portal.");
    const timeline = page.getByRole("region", { name }).getByRole("list", { name: "Timeline" });
    await showTab(page, "Overview");
    await expect(timeline).toContainText("Report version 1 was withdrawn from the client's portal");
    await expect(timeline).toContainText("Sent before the retest results");
    await portal.reload();
    await expect(portalReports.getByText("No report has been published yet.")).toBeVisible();
    expect((await portal.request.get(href)).status()).toBe(404);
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
