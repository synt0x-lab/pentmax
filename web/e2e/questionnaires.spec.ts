// End-to-end scoping questionnaires against the real binary
// and MySQL: an admin makes a template in the editor, sends it from an
// engagement, the client's portal user saves a draft and submits it, and
// the tester returns it once and then turns the target lists into scope
// items after reviewing them.
import { expect, test, type Browser, type Page } from "@playwright/test";
import { totp } from "./totp";
import { admin, signInInternal } from "./users";
import { showTab } from "./tabs";

const password = "lantern moss counts 17 herons";

/**
 * Makes a client with a contact and an engagement in scoping, sends the
 * questionnaire of the template titled title from the engagement page, and
 * gives the contact portal access; returns the portal page signed in.
 */
async function sendToNewClient(page: Page, browser: Browser, stamp: string, title: string) {
  const created = await page.request.post("/api/internal/clients", { data: { name: `Questionnaire Co ${stamp}` } });
  expect(created.status()).toBe(201);
  const client = (await created.json()) as { id: string };
  const email = `quinn-${stamp}@questionnaire-co.test`;
  const contact = await page.request.post(`/api/internal/clients/${client.id}/contacts`, {
    data: { name: "Quinn Client", email },
  });
  expect(contact.status()).toBe(201);
  const kid = ((await contact.json()) as { id: string }).id;
  const session = (await (await page.request.get("/api/internal/session")).json()) as { user: { id: string } };
  const name = `Web ${stamp}`;
  const engagement = await page.request.post("/api/internal/engagements", {
    data: { client_id: client.id, name, owner_id: session.user.id },
  });
  expect(engagement.status()).toBe(201);
  const eid = ((await engagement.json()) as { id: string }).id;
  const scoping = await page.request.post(`/api/internal/engagements/${eid}/transitions`, {
    data: { to: "scoping" },
    headers: { "If-Match": '"1"' },
  });
  expect(scoping.status(), await scoping.text()).toBe(200);

  // The admin sends the questionnaire from the engagement.
  await page.getByRole("link", { name: "Engagements" }).click();
  await page.getByRole("button", { name: `Open ${name}` }).click();
  const detail = page.getByRole("region", { name });
  const section = detail.getByRole("region", { name: "Scoping questionnaires" });
  await section.getByRole("button", { name: "Send questionnaire" }).click();
  await section.getByLabel("Template").selectOption({ label: title });
  await section.getByRole("button", { name: "Send", exact: true }).click();
  await expect(page.getByRole("status")).toContainText("The questionnaire was sent.");
  await expect(section.getByText(/Not started/)).toBeVisible();

  // The contact gets portal access.
  const invitation = await page.request.post(`/api/internal/clients/${client.id}/contacts/${kid}/invitation`);
  expect(invitation.status(), await invitation.text()).toBe(201);
  const token = ((await invitation.json()) as { token: string }).token;
  const ctx = await browser.newContext();
  const portal = await ctx.newPage();
  await portal.goto(`/portal/invite#${token}`);
  await portal.getByLabel(/^Password/).fill(password);
  await portal.getByLabel("Repeat password").fill(password);
  await portal.getByRole("button", { name: "Create account" }).click();
  await portal.getByRole("button", { name: "Set up an authenticator app" }).click();
  const secret = (await portal.getByLabel("Setup key").textContent()) ?? "";
  await portal.getByLabel("Code from the app").fill(totp(secret));
  await portal.getByRole("button", { name: "Confirm" }).click();
  await portal.getByRole("button", { name: "I have saved my recovery codes" }).click();
  return { name, detail, section, ctx, portal };
}
test("a questionnaire goes from template to scope items", async ({ page, browser }) => {
  await signInInternal(page, admin);
  const stamp = String(Date.now());
  const title = `Scoping ${stamp}`;

  // The admin starts from the example and renames it; the preview follows.
  await page.getByRole("link", { name: "Questionnaires" }).click();
  await page.getByRole("button", { name: "New template" }).click();
  await page.getByRole("tab", { name: "JSON" }).click();
  const editor = page.getByLabel(/^Template \(JSON Schema\)/);
  const example = await editor.inputValue();
  await editor.fill(example.replace('"Web application and external network test"', JSON.stringify(title)));
  const preview = page.getByRole("region", { name: "Preview" });
  await expect(preview.getByRole("heading", { name: title })).toBeVisible();
  await expect(preview.getByLabel(/^Web applications to test/)).toBeVisible();
  await page.getByRole("button", { name: "Create template" }).click();
  await expect(page.getByRole("status")).toHaveText("The template was created.");
  await expect(page.getByText(title)).toBeVisible();

  const { name, detail, section, ctx, portal } = await sendToNewClient(page, browser, stamp, title);
  // The client answers in two sittings: a draft, then the submission.
  await portal.getByRole("link", { name }).click();
  await portal.getByRole("link", { name: title }).click();
  await portal.getByLabel(/^Web applications to test/).fill(`https://app-${stamp}.example.test/\nnot a url`);
  await portal.getByRole("button", { name: "Save draft" }).click();
  await expect(portal.getByRole("status")).toHaveText("Your answers were saved. You can continue later.");
  await portal.getByRole("button", { name: "Submit answers" }).click();
  await expect(portal.getByRole("alert")).toHaveText("Some answers need your attention; see the marked questions.");
  await expect(portal.getByLabel(/^Which environment do we test/)).toHaveAttribute("aria-invalid", "true");
  await portal.getByLabel(/^Which environment do we test/).selectOption("Staging");
  await portal.getByLabel(/^Who should we call/).fill("Quinn, +36 1 234 5678");
  await portal.getByRole("button", { name: "Submit answers" }).click();
  await expect(portal.getByText(/^Submitted on /)).toBeVisible();

  // The tester returns it once; the client sees the reason and resubmits.
  await page.reload();
  await page.getByRole("button", { name: `Open ${name}` }).click();
  await section.getByRole("button", { name: `Open ${title}` }).click();
  await expect(section.getByText("Quinn, +36 1 234 5678")).toBeVisible();
  await section.getByRole("button", { name: "Return to the client…" }).click();
  await section.getByLabel(/^What should the client add/).fill("Please add the API host as well.");
  await section.getByRole("button", { name: "Return", exact: true }).click();
  await expect(page.getByRole("status")).toHaveText(`${title} was returned to the client.`);

  await portal.reload();
  await expect(portal.getByText("Please add the API host as well.")).toBeVisible();
  await portal.getByLabel(/^Domains to include/).fill(`api-${stamp}.example.test`);
  await portal.getByRole("button", { name: "Submit answers" }).click();
  await expect(portal.getByText(/^Submitted on /)).toBeVisible();

  // The tester reviews the proposals: the invalid line is left out.
  await page.reload();
  await page.getByRole("button", { name: `Open ${name}` }).click();
  await section.getByRole("button", { name: `Open ${title}` }).click();
  await section.getByRole("button", { name: "Add targets to the scope…" }).click();
  const review = section.getByRole("region", { name: "Add targets to the scope" });
  await expect(review.getByRole("checkbox", { name: "Add not a url" })).not.toBeChecked();
  await review.getByRole("button", { name: "Add 2 targets to the scope" }).click();
  await expect(section.getByText(/^Targets were added to the scope on/)).toBeVisible();
  const scope = detail.getByRole("region", { name: "Scope" });
  await showTab(page, "Scope");
  await expect(scope.getByRole("table")).toContainText(`https://app-${stamp}.example.test/`);
  await expect(scope.getByRole("table")).toContainText(`api-${stamp}.example.test`);

  // Submitted questionnaires are kept: no withdrawing.
  await expect(section.getByRole("button", { name: "Withdraw" })).toHaveCount(0);
  await ctx.close();
});

// A conditional question built in the visual builder; the
// saved template is the JSON tab's text byte for byte, and the client can
// submit while the required conditional question is hidden.
test("a conditional question built in the builder is required only while shown", async ({ page, browser }) => {
  await signInInternal(page, admin);
  const stamp = String(Date.now());
  const title = `Conditional ${stamp}`;

  await page.getByRole("link", { name: "Questionnaires" }).click();
  await page.getByRole("button", { name: "New template" }).click();
  const builder = page.getByRole("tabpanel");
  await builder.getByLabel("Title", { exact: true }).fill(title);

  await builder.getByLabel("New question of kind").selectOption("boolean");
  await builder.getByRole("button", { name: "Add question" }).click();
  const vpn = builder.getByRole("listitem", { name: /^Question 12:/ });
  await vpn.getByLabel("Question", { exact: true }).fill("Is there a VPN?");
  await expect(vpn.getByLabel(/^Name/)).toHaveValue("is_there_a_vpn");

  await builder.getByLabel("New question of kind").selectOption("long_text");
  await builder.getByRole("button", { name: "Add question" }).click();
  const details = builder.getByRole("listitem", { name: /^Question 13:/ });
  await details.getByLabel("Question", { exact: true }).fill("VPN access details");
  await details.getByLabel("Required").check();
  await details.getByLabel("Show this question").selectOption("is_there_a_vpn");
  await expect(details.getByText("Required only while it is shown.")).toBeVisible();

  // The preview applies the condition.
  const preview = page.getByRole("region", { name: "Preview" });
  await expect(preview.getByLabel(/^VPN access details/)).toHaveCount(0);
  await preview.getByRole("group", { name: /^Is there a VPN/ }).getByLabel("Yes").check();
  await expect(preview.getByLabel(/^VPN access details/)).toBeVisible();

  await page.getByRole("tab", { name: "JSON" }).click();
  const shown = await page.getByLabel(/^Template \(JSON Schema\)/).inputValue();
  expect(shown).toContain('"x-pentmax-show-if": {\n        "question": "is_there_a_vpn",\n        "equals": true\n      }');
  await page.getByRole("button", { name: "Create template" }).click();
  await expect(page.getByRole("status")).toHaveText("The template was created.");

  // Saved byte for byte as the JSON tab showed it.
  const list = (await (await page.request.get("/api/internal/questionnaire-templates")).json()) as {
    templates: { id: string; title: string }[];
  };
  const tid = list.templates.find((x) => x.title === title)?.id ?? "";
  const saved = (await (await page.request.get(`/api/internal/questionnaire-templates/${tid}`)).json()) as {
    schema: string;
  };
  expect(saved.schema).toBe(shown);

  const { name, ctx, portal } = await sendToNewClient(page, browser, stamp, title);
  await portal.getByRole("link", { name }).click();
  await portal.getByRole("link", { name: title }).click();
  await portal.getByLabel(/^Web applications to test/).fill(`https://app-${stamp}.example.test/`);
  await portal.getByLabel(/^Which environment do we test/).selectOption("Staging");
  await portal.getByLabel(/^Who should we call/).fill("Quinn, +36 1 234 5678");

  // Shown: required.
  const vpnGroup = portal.getByRole("group", { name: /^Is there a VPN/ });
  await expect(portal.getByLabel(/^VPN access details/)).toHaveCount(0);
  await vpnGroup.getByLabel("Yes").check();
  await portal.getByLabel(/^VPN access details/).fill("Kept but not sent once hidden");
  await portal.getByLabel(/^VPN access details/).fill("");
  await portal.getByRole("button", { name: "Submit answers" }).click();
  await expect(portal.getByRole("alert")).toHaveText("Some answers need your attention; see the marked questions.");
  await expect(portal.getByLabel(/^VPN access details/)).toHaveAttribute("aria-invalid", "true");

  // Hidden: not required, and a kept answer is not sent.
  await portal.getByLabel(/^VPN access details/).fill("Kept but not sent");
  await vpnGroup.getByLabel("No").check();
  await expect(portal.getByLabel(/^VPN access details/)).toHaveCount(0);
  await portal.getByRole("button", { name: "Submit answers" }).click();
  await expect(portal.getByText(/^Submitted on /)).toBeVisible();
  await expect(portal.getByText("Kept but not sent")).toHaveCount(0);
  await ctx.close();
});