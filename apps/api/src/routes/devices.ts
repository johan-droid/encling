import { Hono } from "hono";
import type { AppContext } from "../types";
import { requireAuth } from "../lib/middleware";
import { randomTokenBase64Url } from "../lib/jwt";

const MAX_DEVICES_PER_USER = 3;
const ALLOWED_PLATFORMS = new Set(["android", "windows", "linux"]);

export const deviceRoutes = new Hono<AppContext>();

deviceRoutes.use("*", requireAuth);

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

  const countRow = await c.env.DB.prepare(
    "SELECT COUNT(*) as cnt FROM devices WHERE user_id = ?1"
  )
    .bind(userId)
    .first<{ cnt: number }>();

  if ((countRow?.cnt ?? 0) >= MAX_DEVICES_PER_USER) {
    return c.json(
      { error: { code: "device_limit", message: "Maximum 3 devices allowed per account" } },
      409
    );
  }

  const id = `dev_${randomTokenBase64Url(12)}`;
  const now = Math.floor(Date.now() / 1000);

  try {
    await c.env.DB.prepare(
      "INSERT INTO devices (id, user_id, public_key, platform, created_at) VALUES (?1, ?2, ?3, ?4, ?5)"
    )
      .bind(id, userId, body.publicKey, body.platform, now)
      .run();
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

  // Delete dependent leases before deleting the device row to satisfy foreign key constraints.
  await c.env.DB.prepare("DELETE FROM leases WHERE device_id = ?1")
    .bind(deviceId)
    .run();

  await c.env.DB.prepare(
    "DELETE FROM devices WHERE id = ?1 AND user_id = ?2"
  )
    .bind(deviceId, userId)
    .run();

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
