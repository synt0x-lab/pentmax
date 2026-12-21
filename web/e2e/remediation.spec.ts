// End-to-end remediation against the real binary, MySQL,
// the job worker and the renderer: a finding reaches the client's portal
// with a published report, the client reports a fix with a note, the
// pentester sees it on the finding and reopens it, and the client sees the
// answer without the team member's name. Without Typst the server has no
// renderer, and the test is skipped.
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

test("the client reports a fix on a published finding and the team answers", async ({ page, browser }) => {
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
    const client = (await (await adminPage.request.post("/api/internal/clients", { data: { name: `Remedy Co ${stamp}` } })).json()) as {
      id: string;
    };
    const contact = await adminPage.request.post(`/api/internal/clients/${client.id}/contacts`, {
      data: { name: "Rita Client", email: `rita-${stamp}@remedy-co.test` },
    });
    expect(contact.status()).toBe(201);
    const kid = ((await contact.json()) as { id: string }).id;
    const name = `Remediation ${stamp}`;
    const created = await adminPage.request.post("/api/internal/engagements", { data: { client_id: client.id, name, owner_id: owner } });
    expect(created.status()).toBe(201);
    const eid = ((await created.json()) as { id: string }).id;

    // The pentester records a finding and asks for a report version.
    await signInInternal(page, pentester);
    const title = `Stored XSS ${stamp}`;
    const f = await page.request.post(`/api/internal/engagements/${eid}/findings`, { data: { title, severity: "high" } });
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
    // The finding is a draft: the admin acknowledges that and publishes.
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

    // The contact gets portal access and sees the finding, with the notice
    // that the details are in the report.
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
    const portalFindings = portal.getByRole("region", { name: "Findings and remediation" });
    await expect(portalFindings).toContainText("are in the report");
    const item = portalFindings.getByRole("listitem", { name: "Finding 1" });
    await expect(item).toContainText(title);
    await expect(item).toContainText("Open");

    // The client reports the fix.
    await item.getByRole("button", { name: "Remediation of finding 1" }).click();
    const form = item.getByRole("form", { name: "Change the remediation status" });
    await form.getByLabel("Fix reported").check();
    await form.getByRole("textbox").fill("Deployed in release 2.4.1.");
    await form.getByRole("button", { name: "Save" }).click();
    await expect(item.getByRole("status")).toContainText("The remediation status was saved");
    await expect(item.getByText("Fix reported", { exact: true }).first()).toBeVisible();

    // The pentester sees it on the finding and reopens it.
    await page.getByRole("link", { name: "Engagements" }).click();
    await page.getByRole("button", { name: `Open ${name}` }).click();
    const findings = page.getByRole("region", { name }).getByRole("region", { name: "Findings" });
    await showTab(page, "Findings");
    await findings.getByRole("button", { name: title }).click();
    const remediation = findings.getByRole("article", { name: title }).getByRole("region", { name: /Remediation/ });
    const history = remediation.getByRole("list", { name: "Remediation history" });
    await expect(history).toContainText("Rita Client (client, portal)");
    await expect(history).toContainText("Deployed in release 2.4.1.");
    const answer = remediation.getByRole("form", { name: "Change the remediation status" });
    await answer.getByLabel("Open").check();
    await answer.getByRole("textbox").fill("Still reproducible on /search.");
    await answer.getByRole("button", { name: "Save" }).click();
    await expect(remediation.getByRole("status")).toHaveText("The remediation status was saved.");

    // The client sees the answer from the testing team, without a name.
    await portal.reload();
    await portalFindings.getByRole("button", { name: "Remediation of finding 1" }).click();
    const portalHistory = portalFindings.getByRole("list", { name: "Remediation history" });
    await expect(portalHistory).toContainText("Testing team");
    await expect(portalHistory).toContainText("Still reproducible on /search.");
    await expect(portalHistory).not.toContainText("Pete");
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
