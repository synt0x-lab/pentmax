// End-to-end SARIF export against the real binary and MySQL: the panel says
// what the file holds, a draft is exported only on request, and the file holds
// neither the evidence nor its name.
import { readFile } from "node:fs/promises";
import { expect, test } from "@playwright/test";
import { showTab } from "./tabs";
import { admin, signInInternal } from "./users";

interface Sarif {
  readonly version: string;
  readonly runs: readonly {
    readonly tool: { readonly driver: { readonly rules: readonly { readonly fullDescription: { readonly text: string } }[] } };
    readonly results: readonly { readonly message: { readonly text: string }; readonly properties: { readonly findingStatus: string } }[];
  }[];
}

test("findings are exported as SARIF after a warning, drafts only on request", async ({ page }) => {
  const stamp = String(Date.now());
  await signInInternal(page, admin);
  const me = (await (await page.request.get("/api/internal/session")).json()) as { user: { id: string } };
  const c = await page.request.post("/api/internal/clients", { data: { name: `SARIF client ${stamp}` } });
  const g = await page.request.post("/api/internal/engagements", {
    data: { client_id: ((await c.json()) as { id: string }).id, name: `SARIF ${stamp}`, owner_id: me.user.id },
  });
  expect(g.status()).toBe(201);
  const base = `/api/internal/engagements/${((await g.json()) as { id: string }).id}/findings`;
  const add = async (data: object) => {
    const res = await page.request.post(base, { data });
    expect(res.status()).toBe(201);
    return ((await res.json()) as { id: string }).id;
  };
  const fid = await add({ title: "Stored script", severity: "high", cwe: 79, description: "Comments keep it." });
  const ev = await page.request.post(`${base}/${fid}/evidence?filename=client-name.txt`, {
    headers: { "Content-Type": "application/octet-stream" },
    data: Buffer.from("proof"),
  });
  expect(ev.status()).toBe(201);
  let res = await page.request.get(`${base}/${fid}`);
  res = await page.request.put(`${base}/${fid}`, {
    headers: { "If-Match": res.headers()["etag"] ?? "" },
    data: { title: "Stored script", severity: "high", cwe: 79, description: "Payload `<script>alert(1)</script>`:\n\n![client-name.txt](evidence:1)" },
  });
  expect(res.status()).toBe(200);
  res = await page.request.post(`${base}/${fid}/status`, {
    headers: { "If-Match": res.headers()["etag"] ?? "" },
    data: { action: "finalize" },
  });
  expect(res.status()).toBe(200);
  await add({ title: "Still a draft", severity: "low" });

  await page.getByRole("link", { name: "Engagements" }).click();
  await page.getByRole("button", { name: `Open SARIF ${stamp}` }).click();
  await showTab(page, "Findings");
  await page.getByRole("button", { name: "Export SARIF" }).click();
  const panel = page.getByRole("region", { name: "Export as SARIF" });
  await expect(panel).toContainText("The file holds client data");
  const download = async () => {
    const [d] = await Promise.all([page.waitForEvent("download"), panel.getByRole("button", { name: "Download SARIF" }).click()]);
    expect(d.suggestedFilename()).toMatch(/^findings-[0-9a-f-]{36}\.sarif$/);
    const text = await readFile(await d.path(), "utf8");
    expect(text).not.toContain("client-name");
    return (JSON.parse(text) as Sarif).runs[0];
  };
  const final = await download();
  expect(final?.results.map((r) => r.message.text)).toEqual(["Stored script"]);
  expect(final?.tool.driver.rules[0]?.fullDescription.text).toContain("Payload `<script>alert(1)</script>`:\n\n(evidence 1, not included in this file)");

  // The size limit is far away here; the answer is a stand-in for the server's.
  await page.route("**/sarif?*", (r) =>
    r.fulfill({ status: 409, contentType: "application/problem+json", body: JSON.stringify({ status: 409, code: "export_too_large" }) }),
  );
  await panel.getByRole("button", { name: "Download SARIF" }).click();
  await expect(panel.getByRole("alert")).toContainText("too much text for one SARIF file");
  await page.unroute("**/sarif?*");

  await panel.getByRole("checkbox", { name: "Include findings that are not final (1)" }).check();
  const all = await download();
  expect(all?.results.map((r) => r.properties.findingStatus)).toEqual(["final", "draft"]);
});
