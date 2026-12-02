import { describe, expect, it } from "vitest";
import { exportPKCS8, exportSPKI, generateKeyPair } from "jose";
import { accessToken, sha256Hex, verifyAccessToken } from "../src/lib/jwt";
import { allocateLeaseIp } from "../src/lib/ipam";

function createMockD1ForLeases() {
  const leases = new Map<string, { node_id: string; ip: string; device_id: string; expires_at: number }>();

  return {
    prepare(sql: string) {
      let params: unknown[] = [];
      return {
        bind(...args: unknown[]) {
          params = args;
          return this;
        },
        async first<T>() {
          if (sql.includes("SELECT ip FROM leases WHERE node_id = ?1 AND device_id = ?2")) {
            const [nodeId, deviceId] = params as [string, string];
            for (const row of leases.values()) {
              if (row.node_id === nodeId && row.device_id === deviceId) {
                return { ip: row.ip } as T;
              }
            }
          }
          return null;
        },
        async all<T>() {
          if (sql.includes("SELECT ip FROM leases WHERE node_id = ?1")) {
            const [nodeId] = params as [string];
            const results = Array.from(leases.values())
              .filter((r) => r.node_id === nodeId)
              .map((r) => ({ ip: r.ip }));
            return { results: results as T[] };
          }
          return { results: [] as T[] };
        },
        async run() {
          if (sql.startsWith("UPDATE leases SET expires_at")) {
            const [expiresAt, nodeId, ip] = params as [number, string, string];
            const row = leases.get(`${nodeId}:${ip}`);
            if (row) row.expires_at = expiresAt;
          } else if (sql.startsWith("DELETE FROM leases")) {
            const [nodeId, now] = params as [string, number];
            for (const [k, row] of leases.entries()) {
              if (row.node_id === nodeId && row.expires_at <= now) {
                leases.delete(k);
              }
            }
          } else if (sql.startsWith("INSERT INTO leases")) {
            const [nodeId, ip, deviceId, expiresAt] = params as [string, string, string, number];
            const key = `${nodeId}:${ip}`;
            if (leases.has(key)) throw new Error("UNIQUE constraint failed");
            leases.set(key, { node_id: nodeId, ip, device_id: deviceId, expires_at: expiresAt });
          }
          return { success: true };
        },
      };
    },
  } as unknown as D1Database;
}

describe("security & ipam", () => {
  it("rejects tampered JWTs", async () => {
    const { privateKey, publicKey } = await generateKeyPair("EdDSA", { extractable: true });
    const privPem = await exportPKCS8(privateKey);
    const pubPem = await exportSPKI(publicKey);

    const token = await accessToken(privPem, "usr_1", "dev_1");
    const tampered = `${token.slice(0, -4)}AAAA`;
    await expect(verifyAccessToken(pubPem, tampered)).rejects.toThrow();
  });

  it("allocates up to 253 unique /32 IPs and returns null when full", async () => {
    const db = createMockD1ForLeases();
    const now = 1_700_000_000;

    for (let i = 0; i < 253; i++) {
      const lease = await allocateLeaseIp(db, "n1", `dev_${i}`, now);
      expect(lease).not.toBeNull();
      expect(lease?.ip).toBe(`10.8.0.${i + 2}`);
    }

    // 254th unique device should see pool full (null -> 503 no_capacity).
    const overflow = await allocateLeaseIp(db, "n1", "dev_overflow", now);
    expect(overflow).toBeNull();

    // Existing device renews its existing IP cleanly.
    const renewed = await allocateLeaseIp(db, "n1", "dev_0", now + 100);
    expect(renewed?.ip).toBe("10.8.0.2");
  });

  it("computes deterministic sha256Hex for agent sync bodies", async () => {
    const h = await sha256Hex('{"seq":1}');
    expect(h).toHaveLength(64);
    expect(h).toMatch(/^[0-9a-f]{64}$/);
  });
});
