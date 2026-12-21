// Security keys of the end-to-end tests: Chromium's virtual
// authenticator, driven through the DevTools protocol. Every sign-in needs a
// second factor; a security key, unlike a TOTP code, can be used by
// parallel tests of one account without tripping the replay protection, as
// long as the signature counter never goes backwards. The setup project
// (keys.setup.ts) registers one key per worker for every seeded account and
// stores them in keysFile; each worker signs in with its own key.
import { readFileSync } from "node:fs";
import { tmpdir } from "node:os";
import path from "node:path";
import { expect, test, type CDPSession, type Page } from "@playwright/test";

/** Workers of the suite; one key per worker and seeded account. */
export const keysPerUser = 4;

/**
 * The private keys of a throw-away test database, outside the repository
 * (so that the secret scan and backups never see them); rewritten by every
 * run.
 */
export const keysFile = path.join(tmpdir(), "pentmax-e2e", "keys.json");

/** A credential as WebAuthn.getCredentials returns it. */
export interface VirtualCredential {
  readonly credentialId: string;
  readonly isResidentCredential: boolean;
  readonly rpId?: string;
  readonly privateKey: string;
  readonly userHandle?: string;
  readonly signCount: number;
}

interface Authenticator {
  readonly cdp: CDPSession;
  readonly id: string;
}

const authenticators = new WeakMap<Page, Authenticator>();

/** Adds a fresh virtual authenticator to page, replacing an earlier one. */
export async function newAuthenticator(page: Page): Promise<Authenticator> {
  const old = authenticators.get(page);
  if (old !== undefined) {
    await old.cdp.send("WebAuthn.removeVirtualAuthenticator", { authenticatorId: old.id });
  }
  const cdp = old?.cdp ?? (await page.context().newCDPSession(page));
  await cdp.send("WebAuthn.enable");
  const { authenticatorId } = await cdp.send("WebAuthn.addVirtualAuthenticator", {
    options: {
      protocol: "ctap2",
      transport: "usb",
      hasResidentKey: false,
      hasUserVerification: true,
      isUserVerified: true,
      automaticPresenceSimulation: true,
    },
  });
  const a = { cdp, id: authenticatorId };
  authenticators.set(page, a);
  return a;
}

/** The credentials of page's authenticator. */
export async function credentialsOf(page: Page): Promise<VirtualCredential[]> {
  const a = authenticators.get(page);
  if (a === undefined) {
    throw new Error("no virtual authenticator on this page");
  }
  const { credentials } = await a.cdp.send("WebAuthn.getCredentials", { authenticatorId: a.id });
  return credentials;
}

let lastCount = 0;

/**
 * A signature counter above every earlier one of this worker, and above
 * those of a worker that ran before it (time-based), so the server never
 * sees a counter going backwards (it refuses those as cloned keys).
 */
function nextSignCount(): number {
  const timeBased = Math.floor((Date.now() - Date.UTC(2026, 0, 1)) / 100);
  lastCount = Math.max(timeBased, lastCount + 10);
  return lastCount;
}

/** Puts cred into page's authenticator with a fresh counter. */
async function holdKey(page: Page, cred: VirtualCredential): Promise<void> {
  const a = authenticators.get(page) ?? (await newAuthenticator(page));
  await a.cdp.send("WebAuthn.clearCredentials", { authenticatorId: a.id });
  await a.cdp.send("WebAuthn.addCredential", {
    authenticatorId: a.id,
    credential: { ...cred, signCount: nextSignCount() },
  });
}

let seeded: Record<string, VirtualCredential[]> | undefined;

/** This worker's key of a seeded account. */
export function seededKey(email: string): VirtualCredential {
  seeded ??= JSON.parse(readFileSync(keysFile, "utf8")) as Record<string, VirtualCredential[]>;
  const key = seeded[email]?.[test.info().parallelIndex % keysPerUser];
  if (key === undefined) {
    throw new Error(`no security key for ${email}; did the setup project run?`);
  }
  return key;
}

/** Completes a pending second factor with cred. */
export async function verifyWithKey(page: Page, cred: VirtualCredential): Promise<void> {
  await expect(page.getByRole("heading", { name: "Two-step verification" })).toBeVisible();
  await holdKey(page, cred);
  await page.getByRole("button", { name: "Use a security key" }).click();
}

/**
 * Registers a new security key as the first factor of the signed-in account
 * (the set-up page after the sign-in), acknowledges the recovery codes and
 * returns the key and the codes.
 */
export async function enrolKey(page: Page, name = "Test key"): Promise<{ key: VirtualCredential; recoveryCodes: string[] }> {
  await expect(page.getByRole("heading", { name: "Set up two-step verification" })).toBeVisible();
  await newAuthenticator(page);
  await page.getByLabel("Name of the security key").fill(name);
  await page.getByRole("button", { name: "Register a security key" }).click();
  const items = page.getByRole("region", { name: "Recovery codes" }).getByRole("listitem");
  await expect(items).toHaveCount(10);
  const recoveryCodes = await items.allTextContents();
  const [key] = await credentialsOf(page);
  if (key === undefined) {
    throw new Error("the authenticator holds no credential");
  }
  await page.getByRole("button", { name: "I have saved my recovery codes" }).click();
  return { key, recoveryCodes };
}

/** Confirms the re-authentication dialog with the password and cred. */
export async function reauthenticateWithKey(page: Page, password: string, cred: VirtualCredential): Promise<void> {
  const dialog = page.getByRole("dialog", { name: "Confirm it is you" });
  await expect(dialog).toBeVisible();
  await holdKey(page, cred);
  await dialog.getByLabel("Your password").fill(password);
  await dialog.getByRole("button", { name: "Confirm with a security key" }).click();
  await expect(dialog).toBeHidden();
}
