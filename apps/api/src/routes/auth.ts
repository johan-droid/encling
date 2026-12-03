import { Hono } from "hono";
import type { AppContext } from "../types";
import {
  accessToken,
  randomTokenBase64Url,
  sha256Base64Url,
  sha256Hex,
} from "../lib/jwt";
import { requireAuth } from "../lib/middleware";
import {
  buildProviderAuthUrl,
  isAllowedRedirect,
  verifyPkce,
  type OAuthProvider,
} from "../lib/oauth";
import { checkRateLimit } from "../lib/ratelimit";

const REFRESH_TTL_SECONDS = 30 * 24 * 60 * 60;
const ACCESS_TTL_SECONDS = 900;

export const authRoutes = new Hono<AppContext>();

authRoutes.get("/:provider/start", async (c) => {
  const provider = c.req.param("provider") as OAuthProvider;
  if (provider !== "google" && provider !== "github") {
    return c.json({ error: { code: "bad_request", message: "Unsupported provider" } }, 400);
  }

  const ip = c.req.header("CF-Connecting-IP") ?? "unknown";
  if (!(await checkRateLimit(c.env.AUTH_RATE_LIMITER, `auth:${ip}`))) {
    c.header("Retry-After", "60");
    return c.json({ error: { code: "rate_limited", message: "Too many sign-in attempts" } }, 429);
  }

  const challenge = c.req.query("challenge") ?? "";
  const redirect = c.req.query("redirect") ?? "";
  const invite = c.req.query("invite") ?? null;

  if (!challenge || !isAllowedRedirect(redirect)) {
    return c.json({ error: { code: "bad_request", message: "Invalid challenge or redirect" } }, 400);
  }

  const clientId =
    provider === "google" ? c.env.GOOGLE_CLIENT_ID : c.env.GITHUB_CLIENT_ID;
  if (!clientId) {
    return c.json({ error: { code: "bad_request", message: "Provider not configured" } }, 400);
  }

  // Hygiene: oauth_state rows embed the provider PKCE verifier, so drop the
  // expired ones instead of letting them accumulate.
  const now = Math.floor(Date.now() / 1000);
  await c.env.DB.prepare("DELETE FROM oauth_state WHERE expires_at <= ?1").bind(now).run();

  const state = randomTokenBase64Url(24);
  const providerVerifier = randomTokenBase64Url(32);
  const providerChallenge = await sha256Base64Url(providerVerifier);
  const expiresAt = Math.floor(Date.now() / 1000) + 600;

  await c.env.DB.prepare(
    "INSERT INTO oauth_state (state, app_challenge, redirect, provider_verifier, invite, expires_at) VALUES (?1, ?2, ?3, ?4, ?5, ?6)"
  )
    .bind(state, challenge, redirect, providerVerifier, invite, expiresAt)
    .run();

  const callbackUrl = new URL(`/v1/auth/${provider}/callback`, c.req.url).toString();
  const authUrl = buildProviderAuthUrl(provider, clientId, callbackUrl, state, providerChallenge);
  return c.redirect(authUrl, 302);
});

authRoutes.get("/:provider/callback", async (c) => {
  const provider = c.req.param("provider") as OAuthProvider;
  const code = c.req.query("code") ?? "";
  const state = c.req.query("state") ?? "";
  if ((provider !== "google" && provider !== "github") || !code || !state) {
    return c.json({ error: { code: "bad_request", message: "Missing OAuth parameters" } }, 400);
  }

  const now = Math.floor(Date.now() / 1000);
  const stateRow = await c.env.DB.prepare(
    "DELETE FROM oauth_state WHERE state = ?1 AND expires_at > ?2 RETURNING app_challenge, redirect, provider_verifier, invite"
  )
    .bind(state, now)
    .first<{
      app_challenge: string;
      redirect: string;
      provider_verifier: string;
      invite: string | null;
    }>();

  if (!stateRow) {
    return c.json({ error: { code: "bad_request", message: "Invalid or expired state" } }, 400);
  }

  const identity = await exchangeProviderCode(
    provider,
    code,
    new URL(`/v1/auth/${provider}/callback`, c.req.url).toString(),
    stateRow.provider_verifier,
    c.env
  );
  if (!identity) {
    return c.json({ error: { code: "bad_request", message: "Provider token exchange failed" } }, 400);
  }

  let user = await c.env.DB.prepare(
    "SELECT id, status FROM users WHERE provider = ?1 AND provider_sub = ?2"
  )
    .bind(provider, identity.sub)
    .first<{ id: string; status: string }>();

  if (!user) {
    if (!stateRow.invite) {
      return c.json({ error: { code: "invite_required", message: "Valid invite code required" } }, 403);
    }
    const newUserId = `usr_${randomTokenBase64Url(12)}`;

    // Consume the invite and create the user in ONE transaction: a failed or
    // raced user insert (duplicate identity) rolls the invite consumption back
    // instead of burning the invite code.
    try {
      const results = await c.env.DB.batch([
        c.env.DB.prepare(
          `INSERT INTO users (id, email, provider, provider_sub, status, created_at)
           SELECT ?1, ?2, ?3, ?4, 'active', ?5
           WHERE EXISTS (
             SELECT 1 FROM invites WHERE code = ?6 AND used_by IS NULL AND expires_at > ?7
           )`
        ).bind(newUserId, identity.email, provider, identity.sub, now, stateRow.invite, now),
        c.env.DB.prepare(
          "UPDATE invites SET used_by = ?1 WHERE code = ?2 AND used_by IS NULL AND expires_at > ?3"
        ).bind(newUserId, stateRow.invite, now),
      ]);

      const inserted = (results[0]?.meta?.changes ?? 0) > 0;
      if (!inserted) {
        return c.json({ error: { code: "invite_required", message: "Invalid or used invite code" } }, 403);
      }
    } catch {
      // Duplicate (provider, provider_sub) from a concurrent callback, or
      // another insert failure: transaction rolled back, invite preserved.
      return c.json({ error: { code: "invite_required", message: "Invalid or used invite code" } }, 403);
    }

    user = { id: newUserId, status: "active" };
  } else if (user.status !== "active") {
    return c.json({ error: { code: "account_suspended", message: "Account is suspended" } }, 403);
  }

  const oneTimeCode = randomTokenBase64Url(32);
  const codeHash = await sha256Hex(oneTimeCode);
  await c.env.DB.prepare(
    "INSERT INTO auth_codes (hash, user_id, app_challenge, expires_at) VALUES (?1, ?2, ?3, ?4)"
  )
    .bind(codeHash, user.id, stateRow.app_challenge, now + 60)
    .run();

  const target = new URL(stateRow.redirect);
  target.searchParams.set("code", oneTimeCode);
  return c.redirect(target.toString(), 302);
});

authRoutes.post("/token", async (c) => {
  const ip = c.req.header("CF-Connecting-IP") ?? "unknown";
  if (!(await checkRateLimit(c.env.AUTH_RATE_LIMITER, `token:${ip}`))) {
    c.header("Retry-After", "60");
    return c.json({ error: { code: "rate_limited", message: "Too many token requests" } }, 429);
  }

  const body: { code?: string; verifier?: string } = await c.req.json().catch(() => ({}));
  if (!body.code || !body.verifier) {
    return c.json({ error: { code: "bad_request", message: "code and verifier required" } }, 400);
  }

  const now = Math.floor(Date.now() / 1000);
  const codeHash = await sha256Hex(body.code);
  const row = await c.env.DB.prepare(
    "DELETE FROM auth_codes WHERE hash = ?1 AND expires_at > ?2 RETURNING user_id, app_challenge"
  )
    .bind(codeHash, now)
    .first<{ user_id: string; app_challenge: string }>();

  if (!row || !(await verifyPkce(body.verifier, row.app_challenge))) {
    return c.json({ error: { code: "bad_request", message: "Invalid code or verifier" } }, 400);
  }

  // Hygiene: single-use codes are removed on exchange; expired-but-unexchanged
  // codes are purged here.
  await c.env.DB.prepare("DELETE FROM auth_codes WHERE expires_at <= ?1").bind(now).run();

  const user = await c.env.DB.prepare("SELECT status FROM users WHERE id = ?1")
    .bind(row.user_id)
    .first<{ status: string }>();

  if (!user || user.status !== "active") {
    return c.json({ error: { code: "account_suspended", message: "Account is suspended" } }, 403);
  }

  const refreshToken = randomTokenBase64Url(32);
  const refreshHash = await sha256Hex(refreshToken);
  const family = randomTokenBase64Url(16);

  await c.env.DB.prepare(
    "INSERT INTO refresh_tokens (hash, user_id, family, expires_at, used_at) VALUES (?1, ?2, ?3, ?4, NULL)"
  )
    .bind(refreshHash, row.user_id, family, now + REFRESH_TTL_SECONDS)
    .run();

  const jwt = await accessToken(c.env.JWT_PRIVATE_KEY, row.user_id);
  return c.json({
    accessToken: jwt,
    refreshToken,
    expiresIn: ACCESS_TTL_SECONDS,
  });
});

authRoutes.post("/refresh", async (c) => {
  const ip = c.req.header("CF-Connecting-IP") ?? "unknown";
  if (!(await checkRateLimit(c.env.AUTH_RATE_LIMITER, `refresh:${ip}`))) {
    c.header("Retry-After", "60");
    return c.json({ error: { code: "rate_limited", message: "Too many refresh requests" } }, 429);
  }

  const body: { refreshToken?: string; deviceId?: string } = await c.req.json().catch(() => ({}));
  if (!body.refreshToken) {
    return c.json({ error: { code: "bad_request", message: "refreshToken required" } }, 400);
  }

  const now = Math.floor(Date.now() / 1000);
  const hash = await sha256Hex(body.refreshToken);

  const row = await c.env.DB.prepare(
    "UPDATE refresh_tokens SET used_at = ?1 WHERE hash = ?2 AND used_at IS NULL AND expires_at > ?1 RETURNING user_id, family"
  )
    .bind(now, hash)
    .first<{ user_id: string; family: string }>();

  if (!row) {
    // Reused or expired: revoke the whole token family.
    await c.env.DB.prepare(
      "DELETE FROM refresh_tokens WHERE family IN (SELECT family FROM refresh_tokens WHERE hash = ?1)"
    )
      .bind(hash)
      .run();
    return c.json({ error: { code: "invalid_refresh", message: "Refresh token invalid or reused" } }, 401);
  }

  const user = await c.env.DB.prepare("SELECT status FROM users WHERE id = ?1")
    .bind(row.user_id)
    .first<{ status: string }>();

  if (!user || user.status !== "active") {
    await c.env.DB.prepare("DELETE FROM refresh_tokens WHERE family = ?1")
      .bind(row.family)
      .run();
    return c.json({ error: { code: "account_suspended", message: "Account is suspended" } }, 403);
  }

  let verifiedDeviceId: string | undefined;
  if (body.deviceId) {
    const dev = await c.env.DB.prepare(
      "SELECT id FROM devices WHERE id = ?1 AND user_id = ?2"
    )
      .bind(body.deviceId, row.user_id)
      .first<{ id: string }>();
    if (dev) {
      verifiedDeviceId = dev.id;
    }
  }

  const nextRefresh = randomTokenBase64Url(32);
  const nextHash = await sha256Hex(nextRefresh);
  await c.env.DB.prepare(
    "INSERT INTO refresh_tokens (hash, user_id, family, expires_at, used_at) VALUES (?1, ?2, ?3, ?4, NULL)"
  )
    .bind(nextHash, row.user_id, row.family, now + REFRESH_TTL_SECONDS)
    .run();

  const jwt = await accessToken(c.env.JWT_PRIVATE_KEY, row.user_id, verifiedDeviceId);
  return c.json({
    accessToken: jwt,
    refreshToken: nextRefresh,
    expiresIn: ACCESS_TTL_SECONDS,
  });
});

authRoutes.post("/logout", requireAuth, async (c) => {
  const body: { refreshToken?: string } = await c.req.json().catch(() => ({}));
  if (body.refreshToken) {
    const hash = await sha256Hex(body.refreshToken);
    await c.env.DB.prepare(
      "DELETE FROM refresh_tokens WHERE user_id = ?1 AND family IN (SELECT family FROM refresh_tokens WHERE hash = ?2)"
    )
      .bind(c.get("userId"), hash)
      .run();
  } else {
    await c.env.DB.prepare("DELETE FROM refresh_tokens WHERE user_id = ?1")
      .bind(c.get("userId"))
      .run();
  }
  return c.json({ ok: true });
});

async function exchangeProviderCode(
  provider: OAuthProvider,
  code: string,
  redirectUri: string,
  verifier: string,
  env: AppContext["Bindings"]
): Promise<{ sub: string; email: string } | null> {
  if (provider === "google") {
    if (!env.GOOGLE_CLIENT_ID || !env.GOOGLE_CLIENT_SECRET) return null;
    const tokenRes = await fetch("https://oauth2.googleapis.com/token", {
      method: "POST",
      headers: { "Content-Type": "application/x-www-form-urlencoded" },
      body: new URLSearchParams({
        client_id: env.GOOGLE_CLIENT_ID,
        client_secret: env.GOOGLE_CLIENT_SECRET,
        code,
        code_verifier: verifier,
        grant_type: "authorization_code",
        redirect_uri: redirectUri,
      }),
    });
    if (!tokenRes.ok) return null;
    const tokenJson = (await tokenRes.json()) as { access_token?: string };
    if (!tokenJson.access_token) return null;

    const userRes = await fetch("https://openidconnect.googleapis.com/v1/userinfo", {
      headers: { Authorization: `Bearer ${tokenJson.access_token}` },
    });
    if (!userRes.ok) return null;
    const userJson = (await userRes.json()) as { sub?: string; email?: string };
    if (!userJson.sub || !userJson.email) return null;
    return { sub: userJson.sub, email: userJson.email };
  }

  if (!env.GITHUB_CLIENT_ID || !env.GITHUB_CLIENT_SECRET) return null;
  const tokenRes = await fetch("https://github.com/login/oauth/access_token", {
    method: "POST",
    headers: {
      Accept: "application/json",
      "Content-Type": "application/x-www-form-urlencoded",
    },
    body: new URLSearchParams({
      client_id: env.GITHUB_CLIENT_ID,
      client_secret: env.GITHUB_CLIENT_SECRET,
      code,
      redirect_uri: redirectUri,
    }),
  });
  if (!tokenRes.ok) return null;
  const tokenJson = (await tokenRes.json()) as { access_token?: string };
  if (!tokenJson.access_token) return null;

  const userRes = await fetch("https://api.github.com/user", {
    headers: {
      Authorization: `Bearer ${tokenJson.access_token}`,
      "User-Agent": "encling-api",
    },
  });
  if (!userRes.ok) return null;
  const userJson = (await userRes.json()) as { id?: number; email?: string };
  if (!userJson.id) return null;
  return { sub: String(userJson.id), email: userJson.email ?? `${userJson.id}@users.noreply.github.com` };
}
