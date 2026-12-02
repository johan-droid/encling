import { describe, expect, it } from "vitest";
import { exportPKCS8, exportSPKI, generateKeyPair } from "jose";
import { accessToken, sha256Base64Url, verifyAccessToken } from "../src/lib/jwt";
import { isAllowedRedirect, verifyPkce } from "../src/lib/oauth";

describe("jwt", () => {
  it("signs and verifies EdDSA access tokens with sub and did", async () => {
    const { privateKey, publicKey } = await generateKeyPair("EdDSA", {
      extractable: true,
    });
    const privPem = await exportPKCS8(privateKey);
    const pubPem = await exportSPKI(publicKey);

    const token = await accessToken(privPem, "usr_123", "dev_456");
    const claims = await verifyAccessToken(pubPem, token);

    expect(claims.sub).toBe("usr_123");
    expect(claims.did).toBe("dev_456");
  });
});

describe("oauth helpers", () => {
  it("validates PKCE verifier against S256 challenge", async () => {
    const verifier = "a".repeat(43);
    const challenge = await sha256Base64Url(verifier);
    expect(await verifyPkce(verifier, challenge)).toBe(true);
    expect(await verifyPkce("b".repeat(43), challenge)).toBe(false);
    expect(await verifyPkce("short", challenge)).toBe(false);
  });

  it("enforces allowed redirect URIs", () => {
    expect(isAllowedRedirect("http://127.0.0.1:43210/callback")).toBe(true);
    expect(isAllowedRedirect("https://encling.app/auth/callback")).toBe(true);
    expect(isAllowedRedirect("https://evil.example/callback")).toBe(false);
    expect(isAllowedRedirect("http://127.0.0.1:43210/other")).toBe(false);
  });
});
