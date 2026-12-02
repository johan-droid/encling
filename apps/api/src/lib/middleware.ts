import { createMiddleware } from "hono/factory";
import { verifyAccessToken } from "./jwt";
import type { AppContext } from "../types";

export const requireAuth = createMiddleware<AppContext>(async (c, next) => {
  const header = c.req.header("Authorization");
  if (!header || !header.startsWith("Bearer ")) {
    return c.json({ error: { code: "token_expired", message: "Missing bearer token" } }, 401);
  }
  const token = header.slice("Bearer ".length).trim();
  let claims;
  try {
    claims = await verifyAccessToken(c.env.JWT_PUBLIC_KEY, token);
  } catch {
    return c.json({ error: { code: "token_expired", message: "Access token expired or invalid" } }, 401);
  }

  const user = await c.env.DB.prepare("SELECT status FROM users WHERE id = ?1")
    .bind(claims.sub)
    .first<{ status: string }>();

  if (!user || user.status !== "active") {
    return c.json({ error: { code: "account_suspended", message: "Account is suspended" } }, 403);
  }

  c.set("userId", claims.sub);
  if (claims.did) {
    c.set("deviceId", claims.did);
  }
  await next();
});
