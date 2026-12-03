import { Hono } from "hono";
import type { AppContext } from "../types";
import { requireAuth } from "../lib/middleware";
import { auditStatement } from "../lib/audit";
import { randomTokenBase64Url } from "../lib/jwt";

const MAX_DEVICES_PER_USER = 3;
const ALLOWED_PLATFORMS = new Set(["android", "windows", "linux"]);

export const deviceRoutes = new Hono<AppContext>();

deviceRoutes.use("*", requireAuth);

deviceRoutes.get("/", async (c) => {
  const userId = c.get("userId");

  const rows = await c.env.DB.prepare(
    "SELECT id, public_key, platform, created_at FROM devices WHERE user_id = ?1 ORDER BY created_at, id"
  )
    .bind(userId)
    .all<{ id: string; public_key: string; platform: string; created_at: number }>();

  const devices = (rows.results ?? []).map((d) => ({
    id: d.id,
    publicKey: d.public_key,
    platform: d.platform,
    createdAt: d.created_at,
  }));

  return c.json({ devices });
});

deviceRoutes.post("/", async (c) => {
  const userId = c.get("userId");
  const body: { publicKey?: string; platform?: string } = await c.req
    .json()
    .catch(() => ({}));

  if (
    !body.publicKey ||
    !isValidWireGuardPublicKey(body.publicKey) ||
    !body.platform ||
    !ALLOWED_PLATFORMS.has(body.platform)
  ) {
    return c.json({ error: { code: "bad_request", message: "Invalid publicKey or platform" } }, 400);
  }

  const id = `dev_${randomTokenBase64Url(12)}`;
  const now = Math.floor(Date.now() / 1000);

  // Single-statement conditional insert keeps the per-user device limit
  // atomic (no check-then-insert race window).
  try {
    const result = await c.env.DB.prepare(
      `INSERT INTO devices (id, user_id, public_key, platform, created_at)
       SELECT ?1, ?2, ?3, ?4, ?5
       WHERE (SELECT COUNT(*) FROM devices WHERE user_id = ?2) < ${MAX_DEVICES_PER_USER}`
    )
      .bind(id, userId, body.publicKey, body.platform, now)
      .run();

    if ((result.meta?.changes ?? 0) === 0) {
      return c.json(
        { error: { code: "device_limit", message: `Maximum ${MAX_DEVICES_PER_USER} devices allowed per account` } },
        409
      );
    }
  } catch {
    return c.json({ error: { code: "bad_request", message: "Public key already registered" } }, 400);
  }

  return c.json({ id }, 201);
});

deviceRoutes.delete("/:id", async (c) => {
  const userId = c.get("userId");
  const deviceId = c.req.param("id");

  const existing = await c.env.DB.prepare(
    "SELECT id FROM devices WHERE id = ?1 AND user_id = ?2"
  )
    .bind(deviceId, userId)
    .first<{ id: string }>();

  if (!existing) {
    return c.json({ error: { code: "bad_request", message: "Device not found" } }, 404);
  }

  // Phase 4.4 device-revocation fix: delete dependent leases and the device
  // row in ONE transaction so a concurrent session creation cannot re-insert
  // a lease between the two statements (which would fail the FK constraint),
  // and so a partial failure cannot leave inconsistent state. The audit row is
  // part of the same batch and is attributed to the authenticated device owner
  // (not a generic 'admin' string), so revocation is always attributable.
  const now = Math.floor(Date.now() / 1000);
  await c.env.DB.batch([
    c.env.DB.prepare("DELETE FROM leases WHERE device_id = ?1").bind(deviceId),
    c.env.DB.prepare("DELETE FROM devices WHERE id = ?1 AND user_id = ?2").bind(deviceId, userId),
    auditStatement(
      c.env.DB,
      {
        actor: userId,
        action: "device.revoke",
        target: deviceId,
        outcome: "applied",
        correlationId: c.get("correlationId"),
      },
      now
    ),
  ]);

  return c.json({ ok: true });
});

function isValidWireGuardPublicKey(key: string): boolean {
  try {
    const raw = atob(key);
    if (raw.length !== 32) return false;
    for (let i = 0; i < raw.length; i++) {
      if (raw.charCodeAt(i) !== 0) return true;
    }
    return false;
  } catch {
    return false;
  }
}
