// The files of a Vulnatrix release for the import tests: the real v0.1.0, and
// later ones made from it with checksums that fit.
import { createHash } from "node:crypto";
import { readFileSync } from "node:fs";
import { expect, type Locator } from "@playwright/test";

const dir = new URL("../../internal/vulnatrix/testdata/v0.1.0/", import.meta.url);

interface RawFinding {
  readonly id: string;
  impact: string;
  retired?: { since: string; reason: string; replacedBy?: string };
}

interface Release {
  readonly dataset: Buffer;
  readonly schema: Buffer;
  readonly checksums: Buffer;
}

export const release: Release = {
  dataset: readFileSync(new URL("vulnatrix.json", dir)),
  schema: readFileSync(new URL("vulnatrix.schema.json", dir)),
  checksums: readFileSync(new URL("SHA256SUMS", dir)),
};

export function laterRelease(version: string, change: (f: RawFinding) => void): Release {
  const d = JSON.parse(release.dataset.toString("utf8")) as { datasetVersion: string; findings: RawFinding[] };
  d.datasetVersion = version;
  d.findings.forEach(change);
  const dataset = Buffer.from(JSON.stringify(d));
  const sum = (b: Buffer) => createHash("sha256").update(b).digest("hex");
  return {
    dataset,
    schema: release.schema,
    checksums: Buffer.from(`${sum(dataset)}  vulnatrix.json\n${sum(release.schema)}  vulnatrix.schema.json\n`),
  };
}

/** Uploads a release on the library page and waits for its preview. */
export async function preview(library: Locator, r: Release, version: string): Promise<Locator> {
  await library.getByRole("button", { name: "Import from Vulnatrix" }).click();
  const form = library.getByRole("form", { name: "Import from Vulnatrix" });
  for (const [name, buffer] of [
    ["vulnatrix.json", r.dataset],
    ["vulnatrix.schema.json", r.schema],
    ["SHA256SUMS", r.checksums],
  ] as const) {
    await form.getByLabel(name, { exact: true }).setInputFiles({ name, mimeType: "application/octet-stream", buffer });
  }
  await form.getByRole("button", { name: "Check the files" }).click();
  const page = library.getByRole("article", { name: `Vulnatrix ${version}: 56 findings` });
  await expect(page).toBeVisible();
  return page;
}
