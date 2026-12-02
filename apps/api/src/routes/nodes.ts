import { Hono } from "hono";
import type { AppContext } from "../types";
import { requireAuth } from "../lib/middleware";
import { allocateLeaseIp } from "../lib/ipam";
import { checkRateLimit } from "../lib/ratelimit";

const NODE_HEALTHY_WINDOW_SECONDS = 60;

export const nodeRoutes = new Hono<AppContext>();
export const sessionRoutes = new Hono<AppContext>();

nodeRoutes.use("*", requireAuth);
sessionRoutes.use("*", requireAuth);

nodeRoutes.get("/", async (c) => {
  const now = Math.floor(Date.now() / 1000);
  const rows = await c.env.DB.prepare(
    "SELECT id, region, load, last_seen FROM nodes ORDER BY region, load"
  ).all<{ id: string; region: string; load: number | null; last_seen: number | null }>();

  const nodes = (rows.results ?? []).map((n) => ({
    id: n.id,
    region: n.region,
    load: n.load ?? 0,
    healthy: n.last_seen !== null && now - n.last_seen <= NODE_HEALTHY_WINDOW_SECONDS,
  }));

  return c.json({ nodes });
});

sessionRoutes.post("/", async (c) => {
  const userId = c.get("userId");

  if (!(await checkRateLimit(c.env.SESSION_RATE_LIMITER, `session:${userId}`))) {
    c.header("Retry-After", "60");
    return c.json({ error: { code: "rate_limited", message: "Too many session requests" } }, 429);
  }

  const body: { deviceId?: string; nodeId?: string } = await c.req
    .json()
    .catch(() => ({}));

  if (!body.deviceId || !body.nodeId) {
    return c.json({ error: { code: "bad_request", message: "deviceId and nodeId required" } }, 400);
  }

  const device = await c.env.DB.prepare(
    "SELECT id FROM devices WHERE id = ?1 AND user_id = ?2"
  )
    .bind(body.deviceId, userId)
    .first<{ id: string }>();

  if (!device) {
    return c.json({ error: { code: "bad_request", message: "Device not found" } }, 400);
  }

  const now = Math.floor(Date.now() / 1000);
  const month = new Date(now * 1000).toISOString().slice(0, 7);
  const quotaBytes = Number(c.env.QUOTA_BYTES || "21474836480");

  const usage = await c.env.DB.prepare(
    "SELECT bytes FROM usage_month WHERE user_id = ?1 AND month = ?2"
  )
    .bind(userId, month)
    .first<{ bytes: number }>();

  if ((usage?.bytes ?? 0) >= quotaBytes) {
    return c.json({ error: { code: "quota_exceeded", message: "Monthly limit reached" } }, 403);
  }

  const node = await c.env.DB.prepare(
    "SELECT id, endpoint, public_key, last_seen FROM nodes WHERE id = ?1"
  )
    .bind(body.nodeId)
    .first<{ id: string; endpoint: string; public_key: string; last_seen: number | null }>();

  if (!node || node.last_seen === null || now - node.last_seen > NODE_HEALTHY_WINDOW_SECONDS) {
    return c.json({ error: { code: "no_capacity", message: "Node unavailable" } }, 503);
  }

  const lease = await allocateLeaseIp(c.env.DB, node.id, device.id, now);
  if (!lease) {
    return c.json({ error: { code: "no_capacity", message: "Node IP pool full" } }, 503);
  }

  return c.json({
    address: [`${lease.ip}/32`],
    dns: ["10.8.0.1"],
    peer: {
      publicKey: node.public_key,
      endpoint: `${node.endpoint}:51820`,
      allowedIps: ["0.0.0.0/0", "::/0"],
      keepalive: 25,
    },
    expiresAt: new Date(lease.expiresAt * 1000).toISOString(),
  });
});
