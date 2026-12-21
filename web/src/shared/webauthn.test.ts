import { describe, expect, it } from "vitest";
import { creationOptions, fromBase64url, requestOptions, toBase64url } from "./webauthn";

describe("webauthn encoding", () => {
  it("round-trips base64url without padding", () => {
    const bytes = new Uint8Array([0, 251, 255, 62, 63, 1]);
    const s = toBase64url(bytes);
    expect(s).toBe("APv_Pj8B");
    expect(new Uint8Array(fromBase64url(s))).toEqual(bytes);
    expect(new Uint8Array(fromBase64url("AQ=="))).toEqual(new Uint8Array([1]));
  });

  it("decodes the binary fields of the server's options", () => {
    const c = creationOptions({
      publicKey: {
        challenge: "AQID",
        rp: { id: "localhost", name: "Pentmax" },
        user: { id: "BAU", name: "pete@example.test", displayName: "Pete" },
        pubKeyCredParams: [{ type: "public-key", alg: -7 }],
        excludeCredentials: [{ type: "public-key", id: "Bg" }],
      },
    });
    expect(new Uint8Array(c.challenge as ArrayBuffer)).toEqual(new Uint8Array([1, 2, 3]));
    expect(new Uint8Array(c.user.id as ArrayBuffer)).toEqual(new Uint8Array([4, 5]));
    expect(new Uint8Array(c.excludeCredentials?.[0]?.id as ArrayBuffer)).toEqual(new Uint8Array([6]));
    expect(c.rp.id).toBe("localhost");

    const r = requestOptions({ publicKey: { challenge: "AQID", rpId: "localhost" } });
    expect(r.allowCredentials).toBeUndefined();
    expect(r.rpId).toBe("localhost");
  });

  it("rejects malformed options", () => {
    expect(() => requestOptions({ publicKey: { challenge: 42 } })).toThrow(TypeError);
    expect(() => creationOptions(null)).toThrow(TypeError);
  });
});