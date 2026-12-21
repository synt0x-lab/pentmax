// Records the npm packages whose code ends up in the production bundle, with
// their license files, for the third-party notices.
// scripts/licenses classifies them, refuses licenses that are not allowed and
// writes THIRD_PARTY_LICENSES. The file is written outside dist/, so that the
// server does not embed or serve it. Ported from TriageX.
import { mkdirSync, readdirSync, readFileSync, writeFileSync } from "node:fs";
import { dirname, join, sep } from "node:path";
import type { Plugin } from "vite";

/** A package whose code ends up in the production bundle. */
interface BundledPackage {
  name: string;
  version: string;
  /** The `license` field of its package.json, as declared (may be empty). */
  license: string;
  /** Its license and notice files (LICENSE*, LICENCE*, COPYING*, NOTICE*). */
  files: { name: string; text: string }[];
}

const licenseFile = /^(licen[cs]e|copying|notice)([-._].*)?$/i;
const nodeModules = "/node_modules/";

/**
 * Records the packages of every chunk and of every asset (such as a font a
 * stylesheet uses) in `outFile`. Packages whose output is neither (the CSS
 * that Tailwind generates) are named in `alsoBundled`.
 */
export function bundledPackages(outFile: string, alsoBundled: string[] = []): Plugin {
  let root = "";
  return {
    name: "pentmax-bundled-packages",
    apply: "build",
    configResolved(config) {
      root = config.root;
    },
    generateBundle(_options, bundle) {
      const roots = new Set<string>(
        alsoBundled.map((name) => join(root, "node_modules", name).replaceAll(sep, "/")),
      );
      for (const output of Object.values(bundle)) {
        const ids = output.type === "chunk" ? output.moduleIds : output.originalFileNames;
        for (const id of ids) {
          const dir = packageRoot(id);
          if (dir) roots.add(dir);
        }
      }
      const packages = dedupe([...roots].map(readPackage));
      if (packages.length === 0) {
        // React is always bundled; nothing recorded means the plugin broke.
        this.error("bundled-packages: no npm package found in the bundle");
      }
      mkdirSync(dirname(outFile), { recursive: true });
      writeFileSync(outFile, `${JSON.stringify(packages, null, 2)}\n`);
    },
  };
}

/**
 * Returns the directory of the package that contains the module, or undefined
 * for the application's own modules. Scoped packages (`@scope/name`) take two
 * path segments. pnpm's layout (`node_modules/.pnpm/x@1/node_modules/x/...`)
 * works because the last `node_modules` segment is the package's own.
 */
export function packageRoot(id: string): string | undefined {
  // Virtual and query-suffixed module IDs (`\0…`, `?commonjs-proxy`) are cut off.
  const path = id.replace(/^\0/, "").replace(/\?.*$/, "").replaceAll(sep, "/");
  const at = path.lastIndexOf(nodeModules);
  if (at < 0) return undefined;
  const rest = path.slice(at + nodeModules.length).split("/");
  const segments = rest[0]?.startsWith("@") ? 2 : 1;
  if (rest.length <= segments) return undefined;
  return path.slice(0, at + nodeModules.length) + rest.slice(0, segments).join("/");
}

function readPackage(root: string): BundledPackage {
  const manifest = JSON.parse(readFileSync(join(root, "package.json"), "utf8")) as {
    name?: string;
    version?: string;
    license?: unknown;
  };
  const files = readdirSync(root, { withFileTypes: true })
    .filter((e) => e.isFile() && licenseFile.test(e.name))
    .map((e) => ({ name: e.name, text: readFileSync(join(root, e.name), "utf8") }))
    .sort((a, b) => a.name.localeCompare(b.name));
  return {
    name: manifest.name ?? "",
    version: manifest.version ?? "",
    license: typeof manifest.license === "string" ? manifest.license : "",
    files,
  };
}

/** One entry per name and version (a symlinked and a real path may both appear). */
function dedupe(packages: BundledPackage[]): BundledPackage[] {
  const byKey = new Map<string, BundledPackage>();
  for (const p of packages) byKey.set(`${p.name}@${p.version}`, p);
  return [...byKey.values()].sort(
    (a, b) => a.name.localeCompare(b.name) || a.version.localeCompare(b.version),
  );
}
