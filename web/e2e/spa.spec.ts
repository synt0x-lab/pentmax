// End-to-end checks of the embedded SPA under the production CSP.
import { expect, test, type Page } from "@playwright/test";
import { admin, signInInternal } from "./users";

const expectedCSP =
  "default-src 'none'; script-src 'self'; style-src 'self'; img-src 'self'; font-src 'self'; " +
  "connect-src 'self'; manifest-src 'self'; base-uri 'none'; form-action 'self'; " +
  "frame-ancestors 'none'; object-src 'none'; require-trusted-types-for 'script'; trusted-types 'none'";

// The unauthenticated session probe answers 401, which Chromium logs as a
// failed resource load. That is the only console error we accept.
const expectedFailure = /\/api\/(internal|portal)\/session$/;

// Collects console errors, uncaught exceptions and CSP violation reports.
function watchConsole(page: Page): string[] {
  const problems: string[] = [];
  page.on("console", (msg) => {
    if (msg.type() !== "error" && msg.type() !== "warning") {
      return;
    }
    const url = msg.location().url;
    if (msg.type() === "error" && msg.text().includes("401") && expectedFailure.test(url)) {
      return;
    }
    problems.push(`${msg.type()}: ${msg.text()} (${url})`);
  });
  page.on("pageerror", (err) => problems.push(`pageerror: ${err.message}`));
  return problems;
}

async function cspViolations(page: Page): Promise<string[]> {
  return page.evaluate(() => (window as unknown as { __cspViolations?: string[] }).__cspViolations ?? []);
}

test.beforeEach(async ({ page }) => {
  // Init scripts are injected by the browser, not by the page, so they are not
  // subject to the CSP; they record every violation the page triggers.
  await page.addInitScript(() => {
    const w = window as unknown as { __cspViolations: string[] };
    w.__cspViolations = [];
    document.addEventListener("securitypolicyviolation", (e) => {
      w.__cspViolations.push(`${e.violatedDirective} ${e.blockedURI}`);
    });
  });
});

test("internal app loads under the strict CSP without violations", async ({ page }) => {
  const problems = watchConsole(page);
  const response = await page.goto("/");
  expect(response?.status()).toBe(200);
  expect(response?.headers()["content-security-policy"]).toBe(expectedCSP);
  expect(response?.headers()["cache-control"]).toBe("no-store");

  await expect(page.getByRole("heading", { name: "Sign in to Pentmax" })).toBeVisible();
  // Tailwind's stylesheet was applied (external CSS allowed by style-src 'self').
  const bg = await page.locator("header").evaluate((el) => getComputedStyle(el).backgroundColor);
  expect(bg).not.toBe("rgba(0, 0, 0, 0)");

  expect(await cspViolations(page)).toEqual([]);
  expect(problems).toEqual([]);
});

test("client-side navigation and deep links", async ({ page }) => {
  const problems = watchConsole(page);
  await signInInternal(page, admin);

  // A marker on window survives client-side navigation but not a reload.
  await page.evaluate(() => {
    (window as unknown as { __marker: boolean }).__marker = true;
  });
  await page.getByRole("link", { name: "About" }).click();
  await expect(page).toHaveURL("/about");
  await expect(page.getByRole("heading", { name: "About Pentmax" })).toBeVisible();
  // The running server's version and the link to its source.
  await expect(page.getByRole("link", { name: /^https:\/\/github\.com\/synt0x-lab\/pentmax/ })).toBeVisible();
  await expect(page.getByText("Version", { exact: true })).toBeVisible();
  expect(await page.evaluate(() => (window as unknown as { __marker?: boolean }).__marker)).toBe(true);

  // Deep link: the server answers with the app shell for unknown paths.
  await page.reload();
  await expect(page.getByRole("heading", { name: "About Pentmax" })).toBeVisible();
  expect(await page.evaluate(() => (window as unknown as { __marker?: boolean }).__marker)).toBeUndefined();

  await page.goto("/no/such/page");
  await expect(page.getByRole("heading", { name: "Page not found" })).toBeVisible();

  expect(await cspViolations(page)).toEqual([]);
  expect(problems).toEqual([]);
});

test("portal loads its own bundle only", async ({ page }) => {
  const problems = watchConsole(page);
  const scripts: string[] = [];
  page.on("request", (req) => {
    if (req.resourceType() === "script") {
      scripts.push(new URL(req.url()).pathname);
    }
  });

  const response = await page.goto("/portal/");
  expect(response?.headers()["content-security-policy"]).toBe(expectedCSP);
  await expect(page.getByRole("heading", { name: "Sign in to the client portal" })).toBeVisible();

  expect(scripts.some((s) => /^\/assets\/portal-[\w-]+\.js$/.test(s))).toBe(true);
  expect(scripts.filter((s) => /^\/assets\/app-[\w-]+\.js$/.test(s))).toEqual([]);

  expect(await cspViolations(page)).toEqual([]);
  expect(problems).toEqual([]);
});

test("Trusted Types block HTML string sinks", async ({ page }) => {
  await page.goto("/");
  await expect(page.getByRole("heading", { name: "Sign in to Pentmax" })).toBeVisible();
  const result = await page.evaluate(() => {
    try {
      // eslint-disable-next-line no-restricted-syntax -- the test proves the browser rejects it
      document.body.innerHTML = "<img src=x>";
      return "assigned";
    } catch (e) {
      return e instanceof TypeError ? "TypeError" : String(e);
    }
  });
  expect(result).toBe("TypeError");
});

test("assets are immutable and missing files are 404 problems", async ({ page, request }) => {
  const scripts: string[] = [];
  page.on("response", (res) => {
    if (res.request().resourceType() === "script") {
      scripts.push(res.url());
    }
  });
  await page.goto("/");
  await expect(page.getByRole("heading", { name: "Sign in to Pentmax" })).toBeVisible();
  expect(scripts.length).toBeGreaterThan(0);

  const first = scripts[0] ?? "";
  const asset = await request.get(first);
  expect(asset.status()).toBe(200);
  expect(asset.headers()["cache-control"]).toBe("public, max-age=31536000, immutable");
  expect(asset.headers()["content-type"]).toContain("text/javascript");
  expect(asset.headers()["x-content-type-options"]).toBe("nosniff");

  const missing = await request.get("/assets/missing.js");
  expect(missing.status()).toBe(404);
  expect(missing.headers()["content-type"]).toContain("application/problem+json");

  const missingFile = await request.get("/no-such-file.js");
  expect(missingFile.status()).toBe(404);
});

test("unknown API paths stay JSON, never the SPA shell", async ({ request }) => {
  const res = await request.get("/api/internal/does-not-exist");
  // Without a session, unknown API paths answer 401 like existing ones,
  // so anonymous clients cannot probe the route table.
  expect(res.status()).toBe(401);
  expect(res.headers()["content-type"]).toContain("application/problem+json");

  const session = await request.get("/api/internal/session");
  expect(session.status()).toBe(401);
  expect(session.headers()["content-type"]).toContain("application/problem+json");
});
