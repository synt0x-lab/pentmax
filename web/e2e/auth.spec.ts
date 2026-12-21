// End-to-end sign-in and sign-out against the real binary and MySQL.
import { expect, test } from "@playwright/test";
import { admin, client, pentester, secondFactor, signIn, signInInternal } from "./users";

const cookieName = "__Host-pentmax_session";

test("admin signs in, keeps the session across reloads and signs out", async ({ page, context, request }) => {
  await signInInternal(page, admin);

  const cookie = (await context.cookies()).find((c) => c.name === cookieName);
  expect(cookie).toBeDefined();
  expect(cookie?.httpOnly).toBe(true);
  expect(cookie?.secure).toBe(true);
  expect(cookie?.sameSite).toBe("Lax");
  expect(cookie?.path).toBe("/");
  expect(cookie?.expires).toBe(-1); // browser-session cookie
  // The token is not readable by page scripts.
  expect(await page.evaluate(() => document.cookie)).not.toContain(cookieName);

  await page.reload();
  await expect(page.getByRole("heading", { name: `Welcome, ${admin.name}` })).toBeVisible();

  await page.getByRole("button", { name: "Sign out" }).click();
  await expect(page.getByRole("heading", { name: "Sign in to Pentmax" })).toBeVisible();
  expect((await context.cookies()).find((c) => c.name === cookieName)).toBeUndefined();

  // The old token is dead on the server, not just forgotten by the browser.
  const res = await request.get("/api/internal/session", {
    headers: { Cookie: `${cookieName}=${cookie?.value ?? ""}` },
  });
  expect(res.status()).toBe(401);
});

test("the session ID changes on every sign-in", async ({ page, context }) => {
  await signInInternal(page, pentester);
  const first = (await context.cookies()).find((c) => c.name === cookieName)?.value;
  await page.getByRole("button", { name: "Sign out" }).click();
  await signIn(page, pentester);
  await secondFactor(page, pentester);
  const second = (await context.cookies()).find((c) => c.name === cookieName)?.value;
  expect(first).toBeTruthy();
  expect(second).toBeTruthy();
  expect(second).not.toBe(first);
});

test("failed sign-ins show one generic message", async ({ page }) => {
  await page.goto("/");
  const messages: string[] = [];
  for (const attempt of [
    { email: "nobody@example.test", password: "some password here" }, // unknown account
    { email: client.email, password: client.password }, // client account on the internal app
  ]) {
    await signIn(page, attempt);
    const alert = page.getByRole("alert");
    await expect(alert).toBeVisible();
    messages.push((await alert.textContent()) ?? "");
    await expect(page.getByLabel("Password")).toHaveValue("");
  }
  expect(messages[0]).toBe("The e-mail address or password is incorrect.");
  expect(messages[1]).toBe(messages[0]);
});

test("client signs in to the portal only", async ({ page, request }) => {
  await page.goto("/portal/");
  await expect(page.getByRole("heading", { name: "Sign in to the client portal" })).toBeVisible();
  await signIn(page, client);
  await secondFactor(page, client);

  // The client's session does not open the internal API.
  const internal = await page.request.get("/api/internal/session");
  expect(internal.status()).toBe(404);

  // Internal users cannot sign in to the portal.
  const res = await request.post("/api/portal/session", { data: { email: admin.email, password: admin.password } });
  expect(res.status()).toBe(401);
});

test("cross-origin sign-in is rejected", async ({ request }) => {
  const res = await request.post("/api/internal/session", {
    data: { email: admin.email, password: admin.password },
    headers: { Origin: "https://attacker.example", "Sec-Fetch-Site": "cross-site" },
  });
  expect(res.status()).toBe(403);
  expect(res.headers()["set-cookie"]).toBeUndefined();
});
