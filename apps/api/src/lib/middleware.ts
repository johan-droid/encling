import { createMiddleware } from "hono/factory";
import { verifyAccessToken } from "./jwt";
import type { AppContext } from "../types";

export const requireAuth = createMiddleware<AppContext>(async (c, next) => {
  const header = c.req.header("Authorization");
  if (!header || !header.startsWith("Bearer ")) {
    return c.json({ error: { code: "token_expired", message: "Missing bearer token" } }, 401);
  }
  const token = header.slice("Bearer ".length).trim();
  try {
    const claims = await verifyAccessToken(c.env.JWT_PUBLIC_KEY, token);
    c.set("userId", claims.sub);
    if (claims.did) {
      c.set("deviceId", claims.did);
    }
    await next();
  } catch {
    return c.json({ error: { code: "token_expired", message: "Access token expired or invalid" } }, 401);
  }
});
