import { sha256Base64Url } from "./jwt";

export type OAuthProvider = "google" | "github";

const ALLOWED_ANDROID_REDIRECTS = new Set([
  "https://encling.app/auth/callback",
  "app.encling://auth/callback",
]);

export function isAllowedRedirect(redirect: string): boolean {
  if (ALLOWED_ANDROID_REDIRECTS.has(redirect)) {
    return true;
  }
  try {
    const url = new URL(redirect);
    return (
      url.protocol === "http:" &&
      url.hostname === "127.0.0.1" &&
      url.pathname === "/callback"
    );
  } catch {
    return false;
  }
}

export async function verifyPkce(verifier: string, challenge: string): Promise<boolean> {
  if (verifier.length < 43 || verifier.length > 128) {
    return false;
  }
  const computed = await sha256Base64Url(verifier);
  return computed === challenge;
}

export function buildProviderAuthUrl(
  provider: OAuthProvider,
  clientId: string,
  callbackUrl: string,
  state: string,
  challenge: string
): string {
  if (provider === "google") {
    const params = new URLSearchParams({
      client_id: clientId,
      redirect_uri: callbackUrl,
      response_type: "code",
      scope: "openid email",
      state,
      code_challenge: challenge,
      code_challenge_method: "S256",
    });
    return `https://accounts.google.com/o/oauth2/v2/auth?${params.toString()}`;
  }

  const params = new URLSearchParams({
    client_id: clientId,
    redirect_uri: callbackUrl,
    scope: "user:email",
    state,
  });
  return `https://github.com/login/oauth/authorize?${params.toString()}`;
}
