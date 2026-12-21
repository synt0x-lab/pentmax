// End-to-end findings against the real binary and
// MySQL: a pentester records a finding whose title and Markdown carry script
// payloads and whose affected asset lies outside the scope. The payloads
// render as text, no script runs, the out-of-scope asset needs an
// acknowledgement, and the timeline records it.
import { expect, test } from "@playwright/test";
import { admin, pentester, signInInternal } from "./users";
import { showTab } from "./tabs";

const payload = '<img src=x onerror="window.__xss=1">';
const scriptLink = ["javascript", "window.__xss=2"].join(":");

test("a finding with payloads renders inert and acknowledges an out-of-scope asset", async ({ page, browser }) => {
  const stamp = String(Date.now());
  const adminCtx = await browser.newContext();
  const adminPage = await adminCtx.newPage();
  await signInInternal(adminPage, admin);
  const users = (await (await adminPage.request.get("/api/internal/users")).json()) as {
    users: { id: string; email: string }[];
  };
  const owner = users.users.find((u) => u.email === pentester.email)?.id ?? "";
  const c = await adminPage.request.post("/api/internal/clients", { data: { name: `Findings client ${stamp}` } });
  expect(c.status()).toBe(201);
  const created = await adminPage.request.post("/api/internal/engagements", {
    data: { client_id: ((await c.json()) as { id: string }).id, name: `Findings ${stamp}`, owner_id: owner },
  });
  expect(created.status()).toBe(201);
  const g = (await created.json()) as { id: string; name: string };
  const scoped = await adminPage.request.post(`/api/internal/engagements/${g.id}/scope`, {
    data: { type: "cidr", value: "10.0.0.0/24", in_scope: true },
  });
  expect(scoped.status()).toBe(201);
  await adminCtx.close();

  // No dialog may open: alert() or anything else would mean a script ran.
  const dialogs: string[] = [];
  page.on("dialog", (d) => {
    dialogs.push(d.message());
    void d.dismiss();
  });

  await signInInternal(page, pentester);
  await page.getByRole("link", { name: "Engagements" }).click();
  await page.getByRole("button", { name: `Open ${g.name}` }).click();
  const detail = page.getByRole("region", { name: g.name });
  const findings = detail.getByRole("region", { name: "Findings" });
  await showTab(page, "Findings");
  await expect(findings).toContainText("No findings yet.");
  await findings.getByRole("button", { name: "Add finding" }).click();

  const form = findings.getByRole("form", { name: "New finding" });
  const title = `XSS ${payload}`;
  await form.getByLabel("Title").fill(title);
  await form.getByLabel("Severity").selectOption("high");
  await form.getByRole("textbox", { name: "Description" }).fill(
    `${payload}\n\n<script>window.__xss=3</script>\n\n[click me](${scriptLink}) and [OWASP](https://owasp.org/)`,
  );
  // The preview is rendered by the server's parser, as text.
  await form.getByRole("tab", { name: "Preview" }).first().click();
  const preview = form.getByRole("tabpanel", { name: "Description preview" });
  await expect(preview).toContainText(payload);
  await expect(preview.locator("img, script")).toHaveCount(0);
  await form.getByRole("tab", { name: "Write" }).first().click();

  await form.getByRole("button", { name: "Add asset" }).click();
  await form.getByLabel("Asset 1 type").selectOption("ip");
  await form.getByLabel("Asset 1 value").fill("10.0.0.5");
  await form.getByRole("button", { name: "Add asset" }).click();
  await form.getByLabel("Asset 2 type").selectOption("ip");
  await form.getByLabel("Asset 2 value").fill("192.0.2.10");
  await form.getByRole("button", { name: "Add finding" }).click();

  const ack = findings.getByRole("form", { name: "Scope warnings of the finding" });
  await expect(ack).toContainText("Affected asset 2 (192.0.2.10) is not covered by the scope.");
  await ack.getByRole("checkbox").check();
  await ack.getByLabel(/Reason/).fill("Client confirmed the host by e-mail");
  await ack.getByRole("button", { name: "Continue despite the warnings" }).click();
  await expect(findings.getByRole("status")).toHaveText(`The finding “${title}” was added.`);

  const article = findings.getByRole("article", { name: title });
  const description = article.getByLabel("Description");
  await expect(description).toContainText(payload);
  await expect(description).toContainText("<script>window.__xss=3</script>");
  await expect(article.locator("img, script, iframe")).toHaveCount(0);
  await expect(description.getByRole("link", { name: "OWASP" })).toHaveAttribute("href", "https://owasp.org/");
  await expect(description.getByRole("link", { name: "click me" })).toHaveCount(0);
  await expect(article.getByRole("list", { name: "Affected assets" })).toContainText("Not in scope (acknowledged)");
  expect(await page.evaluate(() => (window as unknown as { __xss?: number }).__xss)).toBeUndefined();
  expect(dialogs).toEqual([]);

  // The API answers JSON with the markup escaped.
  const list = await page.request.get(`/api/internal/engagements/${g.id}/findings`);
  expect(list.headers()["content-type"]).toBe("application/json");
  expect(await list.text()).not.toMatch(/[<>]/);

  // The timeline records the acknowledgement with the reason.
  const timeline = detail.getByRole("region", { name: "Lifecycle" }).getByRole("list", { name: "Timeline" });
  await showTab(page, "Overview");
  await expect(timeline).toContainText("Scope warnings of the finding");
  await expect(timeline).toContainText("Client confirmed the host by e-mail");
});

// CVSS: the calculator scores through the server, the
// severity follows the score, and an override needs a reason.
test("a CVSS score sets the severity and an override is justified", async ({ page, browser }) => {
  const stamp = String(Date.now());
  const adminCtx = await browser.newContext();
  const adminPage = await adminCtx.newPage();
  await signInInternal(adminPage, admin);
  const users = (await (await adminPage.request.get("/api/internal/users")).json()) as {
    users: { id: string; email: string }[];
  };
  const owner = users.users.find((u) => u.email === pentester.email)?.id ?? "";
  const c = await adminPage.request.post("/api/internal/clients", { data: { name: `CVSS client ${stamp}` } });
  const created = await adminPage.request.post("/api/internal/engagements", {
    data: { client_id: ((await c.json()) as { id: string }).id, name: `CVSS ${stamp}`, owner_id: owner },
  });
  expect(created.status()).toBe(201);
  const g = (await created.json()) as { id: string; name: string };
  await adminCtx.close();

  await signInInternal(page, pentester);
  await page.getByRole("link", { name: "Engagements" }).click();
  await page.getByRole("button", { name: `Open ${g.name}` }).click();
  const findings = page.getByRole("region", { name: g.name }).getByRole("region", { name: "Findings" });
  await showTab(page, "Findings");
  await findings.getByRole("button", { name: "Add finding" }).click();
  const form = findings.getByRole("form", { name: "New finding" });
  await form.getByLabel("Title").fill("Tie at 4.95");
  // A CVSS 3.1 vector by buttons first: the score comes from the server.
  for (const [metric, value] of [
    ["Attack Vector (AV)", "Network"],
    ["Attack Complexity (AC)", "Low"],
    ["Privileges Required (PR)", "None"],
    ["User Interaction (UI)", "None"],
    ["Scope (S)", "Unchanged"],
    ["Confidentiality (C)", "High"],
    ["Integrity (I)", "High"],
    ["Availability (A)", "High"],
  ] as const) {
    await form.getByRole("radiogroup", { name: metric }).getByRole("radio", { name: value, exact: true }).click();
  }
  await expect(form.getByLabel("CVSS score", { exact: true })).toContainText("Score 9.8 · Critical");
  // Pasting a 4.0 vector switches the version. Its exact score is 4.95; the
  // official FIRST calculator shows 4.9, and so must pentmax.
  await form.getByRole("textbox", { name: "Vector" }).fill("CVSS:4.0/AV:N/AC:L/AT:P/PR:H/UI:A/VC:L/VI:L/VA:L/SC:H/SI:H/SA:H");
  await expect(form.getByRole("radio", { name: "CVSS 4.0" })).toBeChecked();
  await expect(form.getByLabel("CVSS score", { exact: true })).toContainText("Score 4.9 · Medium");
  await expect(form.getByLabel("Severity")).toHaveValue("");
  await form.getByRole("button", { name: "Add finding" }).click();
  await expect(findings.getByRole("status")).toHaveText("The finding “Tie at 4.95” was added.");
  const article = findings.getByRole("article", { name: "Tie at 4.95" });
  await expect(article.getByText("CVSS 4.0 4.9")).toBeVisible();
  await expect(article.getByText("Medium", { exact: true }).first()).toBeVisible();

  // Override: a different severity needs a reason, shown with the finding.
  await article.getByRole("button", { name: "Edit" }).click();
  const edit = findings.getByRole("form", { name: "Edit finding" });
  await edit.getByLabel("Severity").selectOption("high");
  await edit.getByRole("button", { name: "Save finding" }).click();
  // The browser refuses the empty required reason before any request.
  await expect(edit.getByLabel(/Reason for overriding/)).toBeFocused();
  await edit.getByLabel(/Reason for overriding/).fill("Exposed to the internet without VPN.");
  await edit.getByRole("button", { name: "Save finding" }).click();
  await expect(findings.getByRole("status")).toHaveText("The finding “Tie at 4.95” was saved.");
  await expect(article).toContainText("The severity is overridden: the CVSS score rates it Medium.");
  await expect(article).toContainText("Exposed to the internet without VPN.");
  await article.getByRole("button", { name: "Back to the findings" }).click();
  await expect(findings.getByRole("table")).toContainText("(overridden)");
});
