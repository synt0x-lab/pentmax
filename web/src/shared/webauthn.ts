// WebAuthn helpers shared by both applications. The server sends
// the creation and request options as JSON with base64url binary fields
// (as go-webauthn marshals them) and accepts the browser's credential as
// JSON in the same encoding. The conversion is done here by hand: the
// browser's own JSON helpers (parseCreationOptionsFromJSON, toJSON) are not
// available everywhere yet.

/** base64url (no padding) of bytes. */
export function toBase64url(bytes: ArrayBuffer | ArrayBufferView): string {
  const view = bytes instanceof ArrayBuffer ? new Uint8Array(bytes) : new Uint8Array(bytes.buffer, bytes.byteOffset, bytes.byteLength);
  let binary = "";
  for (const b of view) {
    binary += String.fromCharCode(b);
  }
  return btoa(binary).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/, "");
}

/** Bytes of a base64url (or base64) string, with or without padding. */
export function fromBase64url(s: string): ArrayBuffer {
  const b64 = s.replace(/-/g, "+").replace(/_/g, "/");
  const binary = atob(b64 + "=".repeat((4 - (b64.length % 4)) % 4));
  const out = new Uint8Array(binary.length);
  for (let i = 0; i < binary.length; i++) {
    out[i] = binary.charCodeAt(i);
  }
  return out.buffer;
}

type JSONObject = Record<string, unknown>;

function asObject(v: unknown): JSONObject {
  if (typeof v !== "object" || v === null || Array.isArray(v)) {
    throw new TypeError("invalid WebAuthn options");
  }
  return v as JSONObject;
}

function binary(v: unknown): ArrayBuffer {
  if (typeof v !== "string") {
    throw new TypeError("invalid WebAuthn options");
  }
  return fromBase64url(v);
}

function descriptors(v: unknown): PublicKeyCredentialDescriptor[] | undefined {
  if (v === undefined || v === null) {
    return undefined;
  }
  if (!Array.isArray(v)) {
    throw new TypeError("invalid WebAuthn options");
  }
  return v.map((d) => {
    const o = asObject(d);
    return { ...o, id: binary(o["id"]) } as PublicKeyCredentialDescriptor;
  });
}

/** The `publicKey` member of the server's options, which may be wrapped. */
function publicKeyOf(options: unknown): JSONObject {
  const o = asObject(options);
  return "publicKey" in o ? asObject(o["publicKey"]) : o;
}

/** PublicKeyCredentialCreationOptions from the server's JSON. */
export function creationOptions(options: unknown): PublicKeyCredentialCreationOptions {
  const pk = publicKeyOf(options);
  const user = asObject(pk["user"]);
  const out = {
    ...pk,
    challenge: binary(pk["challenge"]),
    user: { ...user, id: binary(user["id"]) },
  } as JSONObject;
  const exclude = descriptors(pk["excludeCredentials"]);
  if (exclude === undefined) {
    delete out["excludeCredentials"];
  } else {
    out["excludeCredentials"] = exclude;
  }
  return out as unknown as PublicKeyCredentialCreationOptions;
}

/** PublicKeyCredentialRequestOptions from the server's JSON. */
export function requestOptions(options: unknown): PublicKeyCredentialRequestOptions {
  const pk = publicKeyOf(options);
  const out = { ...pk, challenge: binary(pk["challenge"]) } as JSONObject;
  const allow = descriptors(pk["allowCredentials"]);
  if (allow === undefined) {
    delete out["allowCredentials"];
  } else {
    out["allowCredentials"] = allow;
  }
  return out as unknown as PublicKeyCredentialRequestOptions;
}

/** The JSON form of a new or asserted credential, as the server expects it. */
function credentialJSON(cred: PublicKeyCredential): Record<string, unknown> {
  const r = cred.response;
  const response: Record<string, unknown> = { clientDataJSON: toBase64url(r.clientDataJSON) };
  if ("attestationObject" in r) {
    const att = r as AuthenticatorAttestationResponse;
    response["attestationObject"] = toBase64url(att.attestationObject);
    if (typeof att.getTransports === "function") {
      response["transports"] = att.getTransports();
    }
  } else {
    const a = r as AuthenticatorAssertionResponse;
    response["authenticatorData"] = toBase64url(a.authenticatorData);
    response["signature"] = toBase64url(a.signature);
    if (a.userHandle !== null) {
      response["userHandle"] = toBase64url(a.userHandle);
    }
  }
  return {
    id: cred.id,
    rawId: toBase64url(cred.rawId),
    type: cred.type,
    response,
    clientExtensionResults: cred.getClientExtensionResults(),
    ...(cred.authenticatorAttachment === null ? {} : { authenticatorAttachment: cred.authenticatorAttachment }),
  };
}

/** Whether this browser can use security keys at all. */
export function webauthnAvailable(): boolean {
  return typeof window !== "undefined" && typeof window.PublicKeyCredential === "function" && "credentials" in navigator;
}

/** Runs navigator.credentials.create with the server's options. */
export async function createCredential(options: unknown): Promise<Record<string, unknown>> {
  const cred = await navigator.credentials.create({ publicKey: creationOptions(options) });
  if (!(cred instanceof PublicKeyCredential)) {
    throw new Error("no credential");
  }
  return credentialJSON(cred);
}

/** Runs navigator.credentials.get with the server's options. */
export async function getAssertion(options: unknown): Promise<Record<string, unknown>> {
  const cred = await navigator.credentials.get({ publicKey: requestOptions(options) });
  if (!(cred instanceof PublicKeyCredential)) {
    throw new Error("no credential");
  }
  return credentialJSON(cred);
}
