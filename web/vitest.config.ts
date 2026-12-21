import react from "@vitejs/plugin-react";
import { defineConfig } from "vitest/config";

export default defineConfig({
  plugins: [react()],
  test: {
    include: ["src/**/*.test.ts", "src/**/*.test.tsx", "bundled-packages.test.ts"],
    environment: "jsdom",
    setupFiles: ["./src/test-setup.ts"],
    restoreMocks: true,
    // Above Testing Library's 5 s wait (src/test-setup.ts), so that a test
    // that waits in vain fails with the DOM it waited on, not a bare timeout.
    testTimeout: 15_000,
  },
});
