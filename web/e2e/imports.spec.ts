// End-to-end tool imports against the real
// binary and MySQL: a pentester imports a Burp Suite export whose issue name
// and HTML carry script payloads. The preview proposes the issues, the
// out-of-scope assets need an acknowledgement, the finding is created as a
// draft with the payloads inert, and Burp's requests (with a session
// cookie) are not imported. A file with an external entity is refused, and
// a foreign engagement's imports do not exist.
import { expect, test, type Page } from "@playwright/test";
import { admin, pentester, signInInternal } from "./users";
import { showTab } from "./tabs";

const payload = '<img src=x onerror="window.__xss=1">';
const escaped = payload.replaceAll("&", "&amp;").replaceAll("<", "&lt;").replaceAll(">", "&gt;").replaceAll('"', "&quot;");

const burp = `<?xml version="1.0"?>
<!DOCTYPE issues [<!ELEMENT issues (issue*)>]>
<issues burpVersion="2026.10">
  <issue>
    <serialNumber>1</serialNumber>
    <type>2097920</type>
    <name>XSS ${escaped}</name>
    <host ip="192.0.2.10">https://app.example.test</host>
    <path><![CDATA[/search]]></path>
    <location><![CDATA[/search [q parameter]]]></location>
    <severity>High</severity>
    <confidence>Firm</confidence>
    <issueBackground><![CDATA[<p>Reflected <b>XSS</b>.</p><script>window.__xss=2</script><img src=x onerror="window.__xss=3"><a href="${["javascript", "window.__xss=4"].join(":")}">bad</a>]]></issueBackground>
    <issueDetail><![CDATA[The payload <b>&lt;script&gt;</b> was reflected.]]></issueDetail>
    <requestresponse>
      <request method="GET" base64="false"><![CDATA[GET /search?q=x HTTP/1.1
Cookie: session=secret-e2e-cookie]]></request>
    </requestresponse>
  </issue>
  <issue>
    <serialNumber>2</serialNumber>
    <type>5245344</type>
    <name>Strict transport security not enforced</name>
    <host ip="192.0.2.10">https://app.example.test</host>
    <path><![CDATA[/]]></path>
    <location><![CDATA[/]]></location>
    <severity>Information</severity>
    <confidence>Certain</confidence>
  </issue>
</issues>
`;

async function setup(adminPage: Page, ownerEmail: string, stamp: string): Promise<{ id: string; name: string }> {
  const users = (await (await adminPage.request.get("/api/internal/users")).json()) as {
    users: { id: string; email: string }[];
  };
  const owner = users.users.find((u) => u.email === ownerEmail)?.id ?? "";
  const c = await adminPage.request.post("/api/internal/clients", { data: { name: `Imports client ${stamp}` } });
  expect(c.status()).toBe(201);
  const g = await adminPage.request.post("/api/internal/engagements", {
    data: { client_id: ((await c.json()) as { id: string }).id, name: `Imports ${stamp}`, owner_id: owner },
  });
  expect(g.status()).toBe(201);
  return (await g.json()) as { id: string; name: string };
}

test("a pentester imports a Burp export into draft findings", async ({ page, browser }) => {
  const stamp = `${String(Date.now())}-a`;
  const adminCtx = await browser.newContext();
  const adminPage = await adminCtx.newPage();
  await signInInternal(adminPage, admin);
  const g = await setup(adminPage, pentester.email, stamp);
  await adminCtx.close();

  const dialogs: string[] = [];
  page.on("dialog", (d) => {
    dialogs.push(d.message());
    void d.dismiss();
  });

  await signInInternal(page, pentester);
  await page.getByRole("link", { name: "Engagements" }).click();
  await page.getByRole("button", { name: `Open ${g.name}` }).click();
  const detail = page.getByRole("region", { name: g.name });
  const imports = detail.getByRole("region", { name: "Tool imports" });
  await showTab(page, "Findings");

  // An external entity is refused with the whole file.
  const xxe = `<?xml version="1.0"?><!DOCTYPE issues [<!ENTITY x SYSTEM "file:///etc/passwd">]><issues>&x;</issues>`;
  await imports.getByLabel("Import scan results").setInputFiles({ name: "xxe.xml", mimeType: "text/xml", buffer: Buffer.from(xxe) });
  await expect(imports.getByRole("alert")).toContainText("is not well-formed XML");

  await imports.getByLabel("Import scan results").setInputFiles({ name: "burp.xml", mimeType: "text/xml", buffer: Buffer.from(burp) });
  const review = imports.getByRole("region", { name: "Import burp.xml" });
  const xss = review.getByRole("checkbox", { name: `Create XSS ${payload}` });
  await expect(xss).toBeChecked();
  await expect(review.getByRole("checkbox", { name: "Create Strict transport security not enforced" })).not.toBeChecked();
  await expect(review).toContainText(`XSS ${payload}`);
  await expect(review).toContainText("1 not in scope");

  // The scope is empty: the assets need an acknowledgement.
  await review.getByRole("button", { name: "Apply: 1 findings, 0 hosts" }).click();
  const ack = review.getByRole("form", { name: "Acknowledge scope warnings" });
  await ack.getByRole("checkbox").check();
  await ack.getByLabel("Reason").fill("Scope is being agreed with the client.");
  await ack.getByRole("button", { name: "Continue despite the warnings" }).click();
  await expect(imports.getByRole("status")).toHaveText("1 draft findings created, 0 scope items added.");
  await expect(review).toHaveCount(0);

  const findings = detail.getByRole("region", { name: "Findings" });
  await showTab(page, "Findings");
  await expect(findings).toContainText(`XSS ${payload}`);
  await expect(findings.locator("img, script")).toHaveCount(0);

  // The finding: a draft with the tool's key, the HTML as Markdown text, and
  // no request or response.
  const list = (await (await page.request.get(`/api/internal/engagements/${g.id}/findings`)).json()) as {
    items: { id: string; title: string }[];
  };
  expect(list.items).toHaveLength(1);
  const f = (await (await page.request.get(`/api/internal/engagements/${g.id}/findings/${list.items[0]?.id ?? ""}`)).json()) as {
    status: string;
    severity: string;
    import_key: string;
    description: string;
    references: string;
    assets: { type: string; value: string }[];
  };
  expect(f.status).toBe("draft");
  expect(f.severity).toBe("high");
  expect(f.import_key).toMatch(/^burp:2097920:[0-9a-f]{8}$/);
  expect(f.assets).toEqual([expect.objectContaining({ type: "url", value: "https://app.example.test/search" })]);
  // Emphasis is reduced to its text; scripts and their content are dropped.
  expect(f.description).toContain("Reflected XSS.");
  // The text "<script>" the scanner reported stays, escaped for Markdown.
  expect(f.description).toContain("The payload \\<script\\> was reflected.");
  expect(f.description).not.toContain("__xss");
  expect(JSON.stringify(f)).not.toContain("secret-e2e-cookie");
  expect(JSON.stringify(f)).not.toContain(["javascript", ""].join(":"));

  // The same export again: the issue is known and not chosen.
  await imports.getByLabel("Import scan results").setInputFiles({ name: "burp.xml", mimeType: "text/xml", buffer: Buffer.from(burp) });
  await expect(review.getByRole("checkbox", { name: `Create XSS ${payload}` })).not.toBeChecked();
  await expect(review).toContainText("Imported before");
  await review.getByRole("button", { name: "Discard import" }).click();
  await expect(imports.getByRole("status")).toHaveText("The import was discarded.");

  expect(dialogs).toEqual([]);
  expect(await page.evaluate(() => (window as unknown as { __xss?: number }).__xss)).toBeUndefined();
});

test("the imports of a foreign engagement do not exist", async ({ page, browser }) => {
  const stamp = `${String(Date.now())}-b`;
  const adminCtx = await browser.newContext();
  const adminPage = await adminCtx.newPage();
  await signInInternal(adminPage, admin);
  const g = await setup(adminPage, admin.email, stamp);
  const created = await adminPage.request.post(`/api/internal/engagements/${g.id}/imports?filename=burp.xml`, {
    headers: { "Content-Type": "application/octet-stream" },
    data: Buffer.from(burp),
  });
  expect(created.status()).toBe(201);
  const iid = ((await created.json()) as { import: { id: string } }).import.id;
  // Only raw bodies are accepted.
  const form = await adminPage.request.post(`/api/internal/engagements/${g.id}/imports?filename=a.xml`, {
    headers: { "Content-Type": "text/plain" },
    data: "<issues/>",
  });
  expect(form.status()).toBe(415);
  await adminCtx.close();

  await signInInternal(page, pentester);
  const missing = "01900000-0000-7000-8000-000000000000";
  for (const eid of [g.id, missing]) {
    const base = `/api/internal/engagements/${eid}/imports`;
    expect((await page.request.get(base)).status()).toBe(404);
    expect((await page.request.get(`${base}/${iid}`)).status()).toBe(404);
    expect((await page.request.post(`${base}/${iid}/apply`, { data: { findings: [0] } })).status()).toBe(404);
    expect((await page.request.delete(`${base}/${iid}`)).status()).toBe(404);
    const up = await page.request.post(`${base}?filename=x.xml`, {
      headers: { "Content-Type": "application/octet-stream" },
      data: Buffer.from(burp),
    });
    expect(up.status()).toBe(404);
  }
});
