// Vite build for the two single-page applications.
//
// The output in dist/ is embedded into the Go binary and served under a
// strict CSP: script-src/style-src 'self', no data: URLs, Trusted Types. The
// settings below keep the build compatible with that policy; the Go test in
// web/build_test.go verifies the result.
import { writeFileSync } from "node:fs";
import { resolve } from "node:path";
import tailwindcss from "@tailwindcss/vite";
import react from "@vitejs/plugin-react";
import { defineConfig, type Plugin } from "vite";
import { bundledPackages } from "./bundled-packages";

const root = import.meta.dirname;

// Vite empties dist/ before building; restore the committed placeholder that
// keeps `go build` working without a frontend build (web/embed.go).
const keepPlaceholder: Plugin = {
  name: "pentmax-keep-dist-placeholder",
  apply: "build",
  closeBundle() {
    writeFileSync(resolve(root, "dist/.gitkeep"), "");
  },
};

// The Go server for `pnpm dev` (task run).
const backend = process.env["PENTMAX_DEV_BACKEND"] ?? "http://127.0.0.1:8080";

export default defineConfig({
  plugins: [
    react(),
    tailwindcss(),
    keepPlaceholder,
    // Input of the third-party notices (scripts/licenses). Tailwind
    // generates CSS (its preflight is part of the bundle), not a JS module.
    bundledPackages(resolve(root, "build/bundled-packages.json"), ["tailwindcss"]),
  ],
  build: {
    outDir: "dist",
    emptyOutDir: true,
    assetsDir: "assets",
    // Never inline assets as data: URLs (the CSP has no data: source).
    assetsInlineLimit: 0,
    // Modern browsers support modulepreload; the polyfill is not needed.
    modulePreload: { polyfill: false },
    // Source maps would publish the source code; not needed in production.
    sourcemap: false,
    // Used by the build test to prove that the portal bundle contains no
    // internal application code. Not served (dot directory).
    manifest: true,
    target: "es2024",
    rolldownOptions: {
      input: {
        app: resolve(root, "index.html"),
        portal: resolve(root, "portal/index.html"),
      },
    },
  },
  server: {
    // Development only; the dev server is not CSP-hardened (Vite injects
    // inline scripts for hot reload). CSP is verified on the production build.
    host: "127.0.0.1",
    port: 5173,
    strictPort: true,
    proxy: {
      "/api": backend,
      "/healthz": backend,
      "/readyz": backend,
    },
  },
});
