const LEASE_TTL_SECONDS = 24 * 60 * 60;
const FIRST_HOST_OCTET = 2;
const LAST_HOST_OCTET = 254;

export interface LeaseResult {
  ip: string;
  expiresAt: number;
}

/**
 * Allocates or renews a /32 IPv4 lease in 10.8.0.2–10.8.0.254 for a device on a node.
 * Handles concurrent allocations for both the same device and different devices safely.
 */
export async function allocateLeaseIp(
  db: D1Database,
  nodeId: string,
  deviceId: string,
  now: number = Math.floor(Date.now() / 1000),
  ttlSeconds: number = LEASE_TTL_SECONDS
): Promise<LeaseResult | null> {
  const expiresAt = now + ttlSeconds;

  const existing = await db
    .prepare("SELECT ip FROM leases WHERE node_id = ?1 AND device_id = ?2")
    .bind(nodeId, deviceId)
    .first<{ ip: string }>();

  if (existing) {
    await db
      .prepare("UPDATE leases SET expires_at = ?1 WHERE node_id = ?2 AND ip = ?3")
      .bind(expiresAt, nodeId, existing.ip)
      .run();
    return { ip: existing.ip, expiresAt };
  }

  // Purge expired leases on this node before scanning the pool.
  await db
    .prepare("DELETE FROM leases WHERE node_id = ?1 AND expires_at <= ?2")
    .bind(nodeId, now)
    .run();

  for (let attempt = 0; attempt < 10; attempt++) {
    const rows = await db
      .prepare("SELECT ip FROM leases WHERE node_id = ?1")
      .bind(nodeId)
      .all<{ ip: string }>();

    const used = new Set((rows.results ?? []).map((r) => r.ip));
    let candidate: string | null = null;
    for (let octet = FIRST_HOST_OCTET; octet <= LAST_HOST_OCTET; octet++) {
      const ip = `10.8.0.${octet}`;
      if (!used.has(ip)) {
        candidate = ip;
        break;
      }
    }

    if (!candidate) {
      return null;
    }

    try {
      await db
        .prepare(
          "INSERT INTO leases (node_id, ip, device_id, expires_at) VALUES (?1, ?2, ?3, ?4)"
        )
        .bind(nodeId, candidate, deviceId, expiresAt)
        .run();
      return { ip: candidate, expiresAt };
    } catch {
      // Check whether a concurrent request already created a lease for this exact device.
      const concurrent = await db
        .prepare("SELECT ip FROM leases WHERE node_id = ?1 AND device_id = ?2")
        .bind(nodeId, deviceId)
        .first<{ ip: string }>();
      if (concurrent) {
        await db
          .prepare("UPDATE leases SET expires_at = ?1 WHERE node_id = ?2 AND ip = ?3")
          .bind(expiresAt, nodeId, concurrent.ip)
          .run();
        return { ip: concurrent.ip, expiresAt };
      }
      // Otherwise another device took the candidate IP; retry with fresh pool scan.
    }
  }

  return null;
}
