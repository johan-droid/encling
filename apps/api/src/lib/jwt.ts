import { SignJWT, importPKCS8, importSPKI, jwtVerify } from "jose";

export interface AccessTokenClaims {
  sub: string;
  did?: string;
}

export async function accessToken(
  pem: string,
  sub: string,
  did?: string
): Promise<string> {
  const key = await importPKCS8(pem, "EdDSA");
  return new SignJWT({ did: did ?? "" })
    .setProtectedHeader({ alg: "EdDSA", kid: "k1" })
    .setSubject(sub)
    .setIssuer("encling")
    .setAudience("encling-api")
    .setIssuedAt()
    .setExpirationTime("15m")
    .sign(key);
}

export async function verifyAccessToken(
  publicPem: string,
  token: string
): Promise<AccessTokenClaims> {
  const key = await importSPKI(publicPem, "EdDSA");
  const { payload } = await jwtVerify(token, key, {
    issuer: "encling",
    audience: "encling-api",
    algorithms: ["EdDSA"],
  });
  if (!payload.sub) {
    throw new Error("Missing sub claim");
  }
  return {
    sub: payload.sub,
    did: typeof payload.did === "string" && payload.did.length > 0 ? payload.did : undefined,
  };
}

export function base64UrlEncode(bytes: Uint8Array): string {
  let binary = "";
  for (let i = 0; i < bytes.length; i++) {
    binary += String.fromCharCode(bytes[i]);
  }
  return btoa(binary).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/, "");
}

export async function sha256Base64Url(input: string): Promise<string> {
  const data = new TextEncoder().encode(input);
  const digest = await crypto.subtle.digest("SHA-256", data);
  return base64UrlEncode(new Uint8Array(digest));
}

export async function sha256Hex(input: string | ArrayBuffer): Promise<string> {
  const data = typeof input === "string" ? new TextEncoder().encode(input) : new Uint8Array(input);
  const digest = await crypto.subtle.digest("SHA-256", data);
  return Array.from(new Uint8Array(digest))
    .map((b) => b.toString(16).padStart(2, "0"))
    .join("");
}

export function randomTokenBase64Url(byteLength = 32): string {
  const bytes = new Uint8Array(byteLength);
  crypto.getRandomValues(bytes);
  return base64UrlEncode(bytes);
}
