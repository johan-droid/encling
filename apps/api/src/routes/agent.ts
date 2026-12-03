import { Hono } from "hono";
import type { AppContext } from "../types";
import { sha256Hex } from "../lib/jwt";

const MAX_CLOCK_SKEW_SECONDS = 60;

interface SyncPayload {
  seq: number;
  load: number;
  usage: Array<{ publicKey: string; rx: number; tx: number }>;
}

export const agentRoutes = new Hono<AppContext>();

agentRoutes.post("/sync", async (c) => {
  const nodeId = c.req.header("X-Node") ?? "";
  const tsHeader = c.req.header("X-Ts") ?? "";
  const nonce = c.req.header("X-Nonce") ?? "";
  const sigHeader = c.req.header("X-Sig") ?? "";

  if (!nodeId || !tsHeader || !nonce || !sigHeader) {
    return c.json({ error: { code: "bad_request", message: "Missing agent headers" } }, 400);
  }

  const ts = Number(tsHeader);
  const now = Math.floor(Date.now() / 1000);
  if (!Number.isFinite(ts) || Math.abs(now - ts) > MAX_CLOCK_SKEW_SECONDS) {
    return c.json({ error: { code: "bad_request", message: "Timestamp out of window" } }, 401);
  }

  const node = await c.env.DB.prepare(
    "SELECT id, agent_key, seq FROM nodes WHERE id = ?1"
  )
    .bind(nodeId)
    .first<{ id: string; agent_key: string; seq: number }>();

  if (!node) {
    return c.json({ error: { code: "bad_request", message: "Unknown node" } }, 401);
  }

  const rawBody = await c.req.text();
  const bodyHash = await sha256Hex(rawBody);
  const canonical = `POST\n/v1/agent/sync\n${tsHeader}\n${nonce}\n${bodyHash}`;

  const sigValid = await verifyEd25519(node.agent_key, sigHeader, canonical);
  if (!sigValid) {
    return c.json({ error: { code: "bad_request", message: "Invalid signature" } }, 401);
  }

  // Reject repeated nonces.
  try {
    await c.env.DB.prepare(
      "INSERT INTO agent_nonces (node_id, nonce, ts) VALUES (?1, ?2, ?3)"
    )
      .bind(nodeId, nonce, ts)
      .run();
  } catch {
    return c.json({ error: { code: "bad_request", message: "Nonce already used" } }, 401);
  }

  // Hygiene: nonces older than twice the timestamp window can never be replayed
  // (such requests are already rejected by the timestamp check), so purge them.
  await c.env.DB.prepare(
    "DELETE FROM agent_nonces WHERE node_id = ?1 AND ts < ?2"
  )
    .bind(nodeId, now - 2 * MAX_CLOCK_SKEW_SECONDS)
    .run();

  let payload: SyncPayload;
  try {
    payload = JSON.parse(rawBody) as SyncPayload;
  } catch {
    return c.json({ error: { code: "bad_request", message: "Invalid JSON body" } }, 400);
  }

  if (!Number.isInteger(payload.seq) || payload.seq < 1) {
    return c.json({ error: { code: "bad_request", message: "Invalid sequence number" } }, 400);
  }

  const month = new Date(now * 1000).toISOString().slice(0, 7);
  let applied = false;
  let reason: "duplicate" | "stale_sequence" | undefined;
  let ackSeq = node.seq;

  if (payload.seq < node.seq) {
    reason = "stale_sequence";
    await c.env.DB.prepare("UPDATE nodes SET last_seen = ?1, load = ?2 WHERE id = ?3")
      .bind(now, payload.load ?? 0, nodeId)
      .run();
  } else if (payload.seq === node.seq) {
    reason = "duplicate";
    await c.env.DB.prepare("UPDATE nodes SET last_seen = ?1, load = ?2 WHERE id = ?3")
      .bind(now, payload.load ?? 0, nodeId)
      .run();
  } else {
    // Idempotency guard: each (node_id, seq) usage event can only be applied once.
    let insertedEvent = false;
    try {
      await c.env.DB.prepare(
        "INSERT INTO agent_usage_events (node_id, seq, applied_at) VALUES (?1, ?2, ?3)"
      )
        .bind(nodeId, payload.seq, now)
        .run();
      insertedEvent = true;
    } catch {
      reason = "duplicate";
    }

    if (insertedEvent) {
      await c.env.DB.prepare(
        "UPDATE nodes SET last_seen = ?1, load = ?2, seq = ?3 WHERE id = ?4 AND seq < ?3"
      )
        .bind(now, payload.load ?? 0, payload.seq, nodeId)
        .run();

      for (const item of payload.usage ?? []) {
        const rx = Number.isFinite(item.rx) && item.rx > 0 ? Math.floor(item.rx) : 0;
        const tx = Number.isFinite(item.tx) && item.tx > 0 ? Math.floor(item.tx) : 0;
        const delta = rx + tx;
        if (delta === 0) continue;

        const dev = await c.env.DB.prepare(
          "SELECT user_id FROM devices WHERE public_key = ?1"
        )
          .bind(item.publicKey)
          .first<{ user_id: string }>();

        if (dev) {
          await c.env.DB.prepare(
            "INSERT INTO usage_month (user_id, month, bytes) VALUES (?1, ?2, ?3) ON CONFLICT(user_id, month) DO UPDATE SET bytes = bytes + excluded.bytes"
          )
            .bind(dev.user_id, month, delta)
            .run();
        }
      }

      applied = true;
      ackSeq = payload.seq;
    } else {
      await c.env.DB.prepare("UPDATE nodes SET last_seen = ?1, load = ?2 WHERE id = ?3")
        .bind(now, payload.load ?? 0, nodeId)
        .run();
    }
  }

  const quotaBytes = Number(c.env.QUOTA_BYTES || "21474836480");
  const peersRes = await c.env.DB.prepare(
    `SELECT d.public_key AS publicKey, l.ip AS ip, l.expires_at AS expiresAt
     FROM leases l
     JOIN devices d ON d.id = l.device_id
     JOIN users u ON u.id = d.user_id
     LEFT JOIN usage_month m ON m.user_id = u.id AND m.month = ?1
     WHERE l.node_id = ?2
       AND l.expires_at > ?3
       AND u.status = 'active'
       AND COALESCE(m.bytes, 0) < ?4`
  )
    .bind(month, nodeId, now, quotaBytes)
    .all<{ publicKey: string; ip: string; expiresAt: number }>();

  return c.json({
    ackSeq,
    applied,
    ...(reason ? { reason } : {}),
    peers: peersRes.results ?? [],
  });
});

async function verifyEd25519(
  publicKeyBase64: string,
  signatureBase64: string,
  message: string
): Promise<boolean> {
  try {
    const pubBytes = Uint8Array.from(atob(publicKeyBase64), (ch) => ch.charCodeAt(0));
    const sigBytes = Uint8Array.from(atob(signatureBase64), (ch) => ch.charCodeAt(0));
    const key = await crypto.subtle.importKey(
      "raw",
      pubBytes,
      { name: "Ed25519" },
      false,
      ["verify"]
    );
    return await crypto.subtle.verify(
      "Ed25519",
      key,
      sigBytes,
      new TextEncoder().encode(message)
    );
  } catch {
    return false;
  }
}
