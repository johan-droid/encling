import { Hono } from "hono";
import type { AppContext } from "../types";

const ALLOWED_NODE_ID = /^[a-z0-9][a-z0-9_-]{0,31}$/;
const ALLOWED_REGION = /^[a-z0-9][a-z0-9-]{1,31}$/;

export const adminRoutes = new Hono<AppContext>();

adminRoutes.use("*", async (c, next) => {
  const expected = c.env.ENROLL_ADMIN_TOKEN;
  if (!expected) {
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
  if (!constantTimeEqual(provided, expected)) {
    return c.json({ error: { code: "unauthorized", message: "Invalid admin token" } }, 401);
  }
  await next();
});

adminRoutes.post("/nodes", async (c) => {
  const body: {
    id?: string;
    region?: string;
    endpoint?: string;
    publicKey?: string;
    agentKey?: string;
  } = await c.req.json().catch(() => ({}));

  if (
    !body.id ||
    !ALLOWED_NODE_ID.test(body.id) ||
    !body.region ||
    !ALLOWED_REGION.test(body.region) ||
    !body.endpoint ||
    !isValidIpEndpoint(body.endpoint) ||
    !body.publicKey ||
    !isValidNonZero32ByteBase64(body.publicKey) ||
    !body.agentKey ||
    !isValidNonZero32ByteBase64(body.agentKey)
  ) {
    return c.json(
      { error: { code: "bad_request", message: "Invalid node enrollment payload" } },
      400
    );
  }

  await c.env.DB.prepare(
    `INSERT INTO nodes (id, region, endpoint, public_key, agent_key, last_seen, load, seq)
     VALUES (?1, ?2, ?3, ?4, ?5, 0, 0.0, 0)
     ON CONFLICT(id) DO UPDATE SET
       region = excluded.region,
       endpoint = excluded.endpoint,
       public_key = excluded.public_key,
       agent_key = excluded.agent_key`
  )
    .bind(body.id, body.region, body.endpoint, body.publicKey, body.agentKey)
    .run();

  return c.json({ id: body.id, region: body.region, enrolled: true }, 201);
});

adminRoutes.post("/nodes/:id/rotate-key", async (c) => {
  const nodeId = c.req.param("id");
  const body: { publicKey?: string; agentKey?: string } = await c.req.json().catch(() => ({}));

  if (!body.publicKey && !body.agentKey) {
    return c.json({ error: { code: "bad_request", message: "publicKey or agentKey required" } }, 400);
  }
  if (body.publicKey && !isValidNonZero32ByteBase64(body.publicKey)) {
    return c.json({ error: { code: "bad_request", message: "Invalid WireGuard publicKey" } }, 400);
  }
  if (body.agentKey && !isValidNonZero32ByteBase64(body.agentKey)) {
    return c.json({ error: { code: "bad_request", message: "Invalid Ed25519 agentKey" } }, 400);
  }

  const existing = await c.env.DB.prepare(
    "SELECT public_key, agent_key FROM nodes WHERE id = ?1"
  )
    .bind(nodeId)
    .first<{ public_key: string; agent_key: string }>();

  if (!existing) {
    return c.json({ error: { code: "bad_request", message: "Node not found" } }, 404);
  }

  await c.env.DB.prepare(
    "UPDATE nodes SET public_key = ?1, agent_key = ?2 WHERE id = ?3"
  )
    .bind(
      body.publicKey ?? existing.public_key,
      body.agentKey ?? existing.agent_key,
      nodeId
    )
    .run();

  return c.json({ id: nodeId, rotated: true });
});

adminRoutes.delete("/nodes/:id", async (c) => {
  const nodeId = c.req.param("id");
  const existing = await c.env.DB.prepare("SELECT id FROM nodes WHERE id = ?1")
    .bind(nodeId)
    .first<{ id: string }>();

  if (!existing) {
    return c.json({ error: { code: "bad_request", message: "Node not found" } }, 404);
  }

  await c.env.DB.prepare("DELETE FROM leases WHERE node_id = ?1").bind(nodeId).run();
  await c.env.DB.prepare("DELETE FROM agent_nonces WHERE node_id = ?1").bind(nodeId).run();
  await c.env.DB.prepare("DELETE FROM agent_usage_events WHERE node_id = ?1").bind(nodeId).run();
  await c.env.DB.prepare("DELETE FROM nodes WHERE id = ?1").bind(nodeId).run();

  return c.json({ id: nodeId, removed: true });
});

adminRoutes.get("/nodes/:id/health", async (c) => {
  const nodeId = c.req.param("id");
  const now = Math.floor(Date.now() / 1000);
  const month = new Date(now * 1000).toISOString().slice(0, 7);

  const node = await c.env.DB.prepare(
    "SELECT id, region, last_seen, load, seq FROM nodes WHERE id = ?1"
  )
    .bind(nodeId)
    .first<{ id: string; region: string; last_seen: number | null; load: number | null; seq: number }>();

  if (!node) {
    return c.json({ error: { code: "bad_request", message: "Node not found" } }, 404);
  }

  const leaseCount = await c.env.DB.prepare(
    "SELECT COUNT(*) as cnt FROM leases WHERE node_id = ?1 AND expires_at > ?2"
  )
    .bind(nodeId, now)
    .first<{ cnt: number }>();

  const totalBytes = await c.env.DB.prepare(
    "SELECT COALESCE(SUM(bytes), 0) as total FROM usage_month WHERE month = ?1"
  )
    .bind(month)
    .first<{ total: number }>();

  return c.json({
    id: node.id,
    region: node.region,
    healthy: node.last_seen !== null && now - node.last_seen <= 60,
    lastSeen: node.last_seen,
    load: node.load ?? 0,
    seq: node.seq,
    activeLeases: leaseCount?.cnt ?? 0,
    monthlyEgressBytes: totalBytes?.total ?? 0,
  });
});

function constantTimeEqual(a: string, b: string): boolean {
  const aBytes = new TextEncoder().encode(a);
  const bBytes = new TextEncoder().encode(b);
  if (aBytes.length !== bBytes.length || aBytes.length === 0) return false;
  let diff = 0;
  for (let i = 0; i < aBytes.length; i++) {
    diff |= aBytes[i] ^ bBytes[i];
  }
  return diff === 0;
}

function isValidNonZero32ByteBase64(val: string): boolean {
  try {
    const raw = atob(val);
    if (raw.length !== 32) return false;
    for (let i = 0; i < raw.length; i++) {
      if (raw.charCodeAt(i) !== 0) return true;
    }
    return false;
  } catch {
    return false;
  }
}

function isValidIpEndpoint(ep: string): boolean {
  const ipv4 = /^(25[0-5]|2[0-4]\d|1\d\d|[1-9]?\d)(\.(25[0-5]|2[0-4]\d|1\d\d|[1-9]?\d)){3}$/;
  const ipv6 = /^[0-9a-fA-F:]+$/;
  return ipv4.test(ep) || (ep.includes(":") && ipv6.test(ep));
}
