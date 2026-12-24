// End-to-end tests against the real `pentmax` binary with the embedded
// production build, a real MySQL (testcontainers) and the strict CSP.
// Run via `task test:e2e`, which builds the frontend and the binary first.
import { defineConfig, devices } from "@playwright/test";
import { keysPerUser } from "./e2e/keys";

const port = 18080;
const isWindows = process.platform === "win32";

// The organization requires review or not, for all findings at once.
// review.spec.ts changes that, and sarif.spec.ts finalizes a finding, which
// works only without review. So these two never run at the same time. All other
// specs pass either way. One that finalizes a finding belongs here too.
const reviewSetting = /(review|sarif)\.spec\.ts$/;

export default defineConfig({
  testDir: "e2e",
  fullyParallel: true,
  // One security key per worker and seeded account (e2e/keys.ts).
  workers: keysPerUser,
  forbidOnly: true,
  retries: 0,
  reporter: [["list"], ["html", { open: "never" }]],
  use: {
    // WebAuthn needs a domain as the relying party ID, not an IP address.
    baseURL: `http://localhost:${String(port)}`,
    trace: "retain-on-failure",
  },
  projects: [
    // Registers the security keys of the seeded accounts (e2e/keys.setup.ts).
    { name: "setup", testMatch: /keys\.setup\.ts/, use: { ...devices["Desktop Chrome"] } },
    { name: "review setting", testMatch: reviewSetting, workers: 1, use: { ...devices["Desktop Chrome"] }, dependencies: ["setup"] },
    { name: "chromium", testIgnore: reviewSetting, use: { ...devices["Desktop Chrome"] }, dependencies: ["setup"] },
  ],
  webServer: {
    // Starts MySQL in a container, applies migrations with bin/pentmax and
    // runs `bin/pentmax serve` (scripts/e2eserver).
    command: `go run -tags integration ./scripts/e2eserver -addr 127.0.0.1:${String(port)} -bin bin/pentmax${isWindows ? ".exe" : ""}`,
    cwd: "..",
    url: `http://127.0.0.1:${String(port)}/readyz`,
    reuseExistingServer: false,
    timeout: 240_000,
    stdout: "pipe",
    stderr: "pipe",
    gracefulShutdown: { signal: "SIGINT", timeout: 30_000 },
  },
});
