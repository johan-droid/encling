import type { Context } from "hono";
import { createMiddleware } from "hono/factory";
import type { AppContext, Env } from "../types";
import { sha256Hex } from "./jwt";

export const ADMIN_ID_PATTERN = /^adm_[A-Za-z0-9_-]{8,40}$/;
export const MIN_ADMIN_TOKEN_LENGTH = 32;

export function isValidAdminId(id: string): boolean {
  return ADMIN_ID_PATTERN.test(id);
}

/**
 * Stable identity for the configured bootstrap credential. Derived from the
 * SHA-256 of the presented token, so it is deterministic across restarts and
 * worker instances without persisting the credential, and distinct credentials
 * produce distinct actors.
 */
export function bootstrapAdminId(tokenHash: string): string {
  return `adm_${tokenHash.slice(0, 24)}`;
}

export function constantTimeEqual(a: string, b: string): boolean {
  const aBytes = new TextEncoder().encode(a);
  const bBytes = new TextEncoder().encode(b);
  if (aBytes.length !== bBytes.length || aBytes.length === 0) return false;
  let diff = 0;
  for (let i = 0; i < aBytes.length; i++) {
    diff |= aBytes[i] ^ bBytes[i];
  }
  return diff === 0;
}

/**
 * Resolves the verified administrator identity for a presented bearer token:
 *   1. a provisioned administrator credential (hash lookup, active only), then
 *   2. the configured bootstrap enrollment credential.
 * Returns null for unknown tokens, suspended administrators, or credentials that
 * match neither path. The presented token never becomes the actor.
 */
export async function resolveAdminId(env: Env, token: string): Promise<string | null> {
  const tokenHash = await sha256Hex(token);
  const row = await env.DB.prepare("SELECT id, status FROM admins WHERE token_hash = ?1")
    .bind(tokenHash)
    .first<{ id: string; status: string }>();

  if (row) {
    return row.status === "active" ? row.id : null;
  }

  const configured = env.ENROLL_ADMIN_TOKEN;
  if (configured && constantTimeEqual(token, configured)) {
    return bootstrapAdminId(tokenHash);
  }
  return null;
}

/**
 * Authorization at the route boundary: every /v1/admin route is mounted behind
 * this middleware, so an unprotected handler cannot be added by accident.
 */
export const requireAdmin = createMiddleware<AppContext>(async (c, next) => {
  if (!c.env.ENROLL_ADMIN_TOKEN) {
    return c.json(
      { error: { code: "not_configured", message: "Admin enrollment token not configured" } },
      503
    );
  }

  const auth = c.req.header("Authorization") ?? "";
  if (!auth.startsWith("Bearer ")) {
    return c.json({ error: { code: "unauthorized", message: "Missing admin token" } }, 401);
  }

  const provided = auth.slice("Bearer ".length).trim();
  if (!provided) {
    return c.json({ error: { code: "unauthorized", message: "Missing admin token" } }, 401);
  }

  const adminId = await resolveAdminId(c.env, provided);
  if (!adminId) {
    return c.json({ error: { code: "unauthorized", message: "Invalid admin token" } }, 401);
  }

  c.set("adminId", adminId);
  await next();
});

/**
 * Reads the verified administrator identity inside an admin handler. Throwing
 * (rather than degrading to a placeholder) means a missing identity can never be
 * written into `audit_log` as an unattributed action.
 */
export function adminActor(c: Context<AppContext>): string {
  const adminId = c.get("adminId");
  if (!adminId) {
    throw new Error("administrator identity missing from verified auth context");
  }
  return adminId;
}
