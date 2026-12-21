// End-to-end personal API tokens against the real binary
// and MySQL: created on the Account page and shown once, used as a Bearer
// token on the token routes only, revoked at once.
import { expect, request, test } from "@playwright/test";
import { pentester, signInInternal } from "./users";

test("a token is created once, works on the token routes only and ends when revoked", async ({ page, baseURL }) => {
  if (baseURL === undefined) {
    throw new Error("no baseURL");
  }
  await signInInternal(page, pentester);
  const name = `e2e script ${String(Date.now())}`;

  await page.goto("/account");
  const section = page.getByRole("region", { name: "API tokens" });
  await section.getByLabel("Token name").fill(name);
  await section.getByLabel("Access").selectOption("write");
  await section.getByLabel("Expires in (days)").fill("7");
  // Just signed in: no re-authentication is asked for.
  await section.getByRole("button", { name: "Create token" }).click();
  const secret = (await section.getByTestId("new-token").textContent()) ?? "";
  expect(secret).toMatch(/^pmx_[A-Za-z0-9_-]{43}$/);
  await section.getByRole("button", { name: "Done" }).click();
  await expect(section.getByTestId("new-token")).toHaveCount(0);
  const row = section.getByRole("row").filter({ hasText: name });
  await expect(row).toContainText("Read and write");
  await expect(row).toContainText("Never");

  // The token, without any cookie.
  const api = await request.newContext({ baseURL, extraHTTPHeaders: { Authorization: `Bearer ${secret}` } });
  const list = await api.get("/api/internal/engagements");
  expect(list.status()).toBe(200);
  // Not a token route, and not token management.
  expect((await api.get("/api/internal/session")).status()).toBe(404);
  expect((await api.get("/api/internal/session/tokens")).status()).toBe(404);
  expect((await api.get("/api/internal/clients")).status()).toBe(404);
  // A wrong token is not signed in.
  const wrong = await request.newContext({ baseURL, extraHTTPHeaders: { Authorization: `Bearer pmx_${"A".repeat(43)}` } });
  expect((await wrong.get("/api/internal/engagements")).status()).toBe(401);
  await wrong.dispose();

  // The use shows; then the token is revoked and stops working at once.
  await page.reload();
  await expect(section.getByRole("row").filter({ hasText: name })).not.toContainText("Never");
  await section.getByRole("button", { name: `Revoke ${name}` }).click();
  await expect(section.getByRole("status")).toContainText("was revoked");
  await expect(section.getByRole("row").filter({ hasText: name })).toHaveCount(0);
  expect((await api.get("/api/internal/engagements")).status()).toBe(401);
  await api.dispose();
});
