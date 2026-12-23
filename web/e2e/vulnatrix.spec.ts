// End-to-end import from Vulnatrix against the real binary and MySQL: an admin
// imports findings of the published v0.1.0, a CWE warning comes with its
// reason, a CWE corrected here survives a later release until it is overwritten
// on purpose, and damaged files are refused.
import { expect, test } from "@playwright/test";
import { showTab } from "./tabs";
import { admin, pentester, signInInternal } from "./users";
import { laterRelease, preview, release } from "./vulnatrix";

test("a release is previewed, imported and imported again without losing edits", async ({ page }) => {
  await signInInternal(page, admin);
  await page.getByRole("link", { name: "Library" }).click();
  const library = page.getByRole("region", { name: "Finding library" });

  // A file that does not fit SHA256SUMS.
  await library.getByRole("button", { name: "Import from Vulnatrix" }).click();
  const form = library.getByRole("form", { name: "Import from Vulnatrix" });
  const upload = (name: string, buffer: Buffer) =>
    form.getByLabel(name, { exact: true }).setInputFiles({ name, mimeType: "application/octet-stream", buffer });
  await upload("vulnatrix.json", Buffer.concat([release.dataset, Buffer.from("\n")]));
  await upload("vulnatrix.schema.json", release.schema);
  await upload("SHA256SUMS", release.checksums);
  await form.getByRole("button", { name: "Check the files" }).click();
  await expect(form.getByRole("alert")).toContainText("vulnatrix.json does not match its line in SHA256SUMS");
  await form.getByRole("button", { name: "Cancel" }).click();

  // The real one: three findings of it.
  const first = await preview(library, release, "0.1.0");
  await expect(first.getByLabel("Command", { exact: true })).toContainText("release.yml@refs/tags/v0.1.0");
  // Exactly one finding warns, and the reason stands next to the warning.
  await expect(first.getByText(/^MITRE (has|does|discourages)|^This is a /)).toHaveCount(1);
  const misc = first.getByRole("listitem", { name: /^VX-MISC-03 / });
  await expect(misc.getByText(/MITRE discourages/)).toContainText("Chosen on purpose by Vulnatrix: The finding covers independent browser protections");
  await first.getByRole("button", { name: "Choose none" }).click();
  const ids = ["VX-MISC-03", "VX-XSS-01", "VX-SQLI-01"];
  for (const vid of ids) {
    await first.getByRole("listitem", { name: new RegExp(`^${vid} `) }).getByRole("checkbox").check();
  }
  await first.getByRole("button", { name: "Import 3 chosen" }).click();
  await expect(first.getByRole("alert")).toContainText("Give a severity to: ");
  await first.getByLabel("Severity for several findings").selectOption("high");
  await first.getByRole("button", { name: "Set for all chosen" }).click();
  await first.getByLabel("Severity of VX-MISC-03").selectOption("low");
  await first.getByRole("checkbox", { name: /Verified OK/ }).check();
  await first.getByRole("button", { name: "Import 3 chosen" }).click();
  await expect(library.getByRole("status")).toHaveText("Vulnatrix 0.1.0 was imported. Templates: 3 added.");

  // The template: warning with its reason, origin, internal note.
  await library.getByLabel("Filter").fill("VX-MISC-03");
  await library.getByRole("button", { name: "Missing or Ineffective HTTP Security Headers" }).click();
  const template = library.getByRole("article", { name: "Missing or Ineffective HTTP Security Headers" });
  await expect(template.getByText(/MITRE discourages/)).toContainText("Chosen on purpose by Vulnatrix");
  await expect(template.getByRole("region", { name: "Internal note" })).toContainText("Vulnatrix VX-MISC-03, version 0.1.0");
  await library.getByRole("button", { name: "Back to the library" }).click();

  // Somebody corrects the CWE of another one.
  await library.getByLabel("Filter").fill("VX-XSS-01");
  await library.getByRole("table").getByRole("button").click();
  const xss = library.getByRole("article");
  await xss.getByRole("button", { name: "Edit severity and CWE" }).click();
  const editor = xss.getByRole("form", { name: "Template severity and CWE" });
  await editor.getByRole("button", { name: "Remove CWE" }).click();
  await editor.getByLabel("Search the CWE List").fill("80");
  await editor.getByLabel("Search the CWE List").press("Enter");
  await editor.getByRole("button", { name: "Save severity and CWE" }).click();
  await expect(xss.getByRole("region", { name: "Internal note" })).toContainText("was changed here");
  await library.getByRole("button", { name: "Back to the library" }).click();

  // A later release changes the text of two and withdraws the third.
  const later = laterRelease("0.2.0", (f) => {
    if (f.id === "VX-XSS-01" || f.id === "VX-MISC-03") {
      f.impact = `New impact of ${f.id}.`;
    } else if (f.id === "VX-SQLI-01") {
      f.retired = { since: "0.2.0", reason: "Split into two findings.", replacedBy: "VX-XSS-02" };
    }
  });
  const second = await preview(library, later, "0.2.0");
  await second.getByRole("region", { name: "New", exact: true }).getByRole("button", { name: "Choose none" }).click();
  const edited = second.getByRole("region", { name: "Edited here" }).getByRole("listitem");
  await expect(edited).toHaveAccessibleName(/^VX-XSS-01 /);
  await expect(edited.getByRole("checkbox")).not.toBeChecked();
  await expect(edited).toContainText("Different: impact, CWE");
  await second.getByRole("button", { name: "Import 2 chosen" }).click();
  await expect(library.getByRole("status")).toHaveText("Vulnatrix 0.2.0 was imported. Templates: 1 updated, 1 marked as withdrawn.");
  await expect(library.getByRole("row", { name: /VX-XSS-01/ })).toContainText("CWE-80");

  // Overwritten only because the admin says so.
  const third = await preview(library, later, "0.2.0");
  await third.getByRole("region", { name: "New", exact: true }).getByRole("button", { name: "Choose none" }).click();
  await third.getByRole("listitem", { name: /^VX-XSS-01 / }).getByRole("checkbox").check();
  await expect(third).toContainText("1 of your own edits will be lost.");
  await third.getByRole("button", { name: "Import 1 chosen" }).click();
  await expect(library.getByRole("status")).toHaveText("Vulnatrix 0.2.0 was imported. Templates: 1 overwritten.");
  await expect(library.getByRole("row", { name: /VX-XSS-01/ })).toContainText("CWE-79");
  await library.getByLabel("Filter").fill("VX-SQLI-01");
  await expect(library.getByRole("row", { name: /VX-SQLI-01/ })).toContainText("Withdrawn by Vulnatrix");

  // Making a finding from the withdrawn one warns first; the user decides.
  const stamp = String(Date.now());
  const c = await page.request.post("/api/internal/clients", { data: { name: `Vulnatrix client ${stamp}` } });
  expect(c.status()).toBe(201);
  const me = (await (await page.request.get("/api/internal/session")).json()) as { user: { id: string } };
  const g = await page.request.post("/api/internal/engagements", {
    data: { client_id: ((await c.json()) as { id: string }).id, name: `Vulnatrix ${stamp}`, owner_id: me.user.id },
  });
  expect(g.status()).toBe(201);
  await page.getByRole("link", { name: "Engagements" }).click();
  await page.getByRole("button", { name: `Open Vulnatrix ${stamp}` }).click();
  await showTab(page, "Findings");
  const findings = page.getByRole("region", { name: "Findings" });
  await findings.getByRole("button", { name: "Add from library" }).click();
  await findings.getByLabel("Filter").fill("VX-SQLI-01");
  await findings.getByRole("button", { name: /^Use template/ }).click();
  const warning = findings.getByRole("alertdialog");
  await expect(warning).toContainText("Vulnatrix withdrew this finding in version 0.2.0: Split into two findings.");
  await expect(warning).toContainText("Its successor is VX-XSS-02, which is not in the library.");
  await warning.getByRole("button", { name: "Use it anyway" }).click();
  await expect(findings.getByRole("status")).toContainText("was added from the library");
});

test("a pentester cannot import", async ({ page }) => {
  await signInInternal(page, pentester);
  await page.getByRole("link", { name: "Library" }).click();
  await expect(page.getByRole("button", { name: "New template" })).toBeVisible();
  await expect(page.getByRole("button", { name: "Import from Vulnatrix" })).toHaveCount(0);
  const res = await page.request.post("/api/internal/library/vulnatrix/preview", { data: { dataset: "", schema: "", checksums: "" } });
  expect(res.status()).toBe(404);
});
