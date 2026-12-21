import { describe, expect, it } from "vitest";
import { packageRoot } from "./bundled-packages";

describe("packageRoot", () => {
  const pnpm = "/src/node_modules/.pnpm";

  it("finds the package in pnpm's layout", () => {
    expect(packageRoot(`${pnpm}/react@19.3.1/node_modules/react/cjs/react.production.js`)).toBe(
      `${pnpm}/react@19.3.1/node_modules/react`,
    );
  });

  it("keeps both segments of a scoped package", () => {
    expect(
      packageRoot(`${pnpm}/@tanstack+query-core@5.105.0/node_modules/@tanstack/query-core/build/index.js`),
    ).toBe(`${pnpm}/@tanstack+query-core@5.105.0/node_modules/@tanstack/query-core`);
  });

  it("strips virtual prefixes and query suffixes", () => {
    expect(packageRoot("\0/src/node_modules/scheduler/index.js?commonjs-proxy")).toBe(
      "/src/node_modules/scheduler",
    );
  });

  it("ignores the application's own modules", () => {
    expect(packageRoot("/src/web/src/internal/app.tsx")).toBeUndefined();
    expect(packageRoot("\0vite/modulepreload-polyfill")).toBeUndefined();
  });

  it("ignores a path that ends at node_modules or a scope", () => {
    expect(packageRoot("/src/node_modules/")).toBeUndefined();
    expect(packageRoot("/src/node_modules/@tanstack")).toBeUndefined();
  });
});
