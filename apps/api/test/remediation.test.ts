import { describe, expect, it } from "vitest";
import { createRequire } from "node:module";
import { readFileSync } from "node:fs";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";

const { DatabaseSync } = createRequire(import.meta.url)("node:sqlite");
import { exportPKCS8, exportSPKI, generateKeyPair } from "jose";
import app from "../src/index";
import { accessToken, sha256Hex } from "../src/lib/jwt";
import { allocateLeaseIp } from "../src/lib/ipam";
import type { Env } from "../src/types";

function createSqliteD1(): D1Database {
  const sqlite = new DatabaseSync(":memory:");
  sqlite.exec("PRAGMA foreign_keys = ON;");

  const migrationsDir = join(dirname(fileURLToPath(import.meta.url)), "..", "migrations");
  for (const file of [
    "0001_init.sql",
    "0002_auth.sql",
    "0003_security_remediation.sql",
  ]) {
    sqlite.exec(readFileSync(join(migrationsDir, file), "utf8"));
  }

  return {
    prepare(sql: string) {
      let args: unknown[] = [];
      // Convert D1 positional ?1, ?2... to SQLite ?1, ?2... (supported directly by SQLite!).
      const stmt = sqlite.prepare(sql);
      return {
        bind(...params: unknown[]) {
          args = params;
          return this;
        },
        async first<T>() {
          const row = stmt.get(...(args as never[])) as T | undefined;
          return row ?? null;
        },
        async all<T>() {
          const results = stmt.all(...(args as never[])) as T[];
          return { results, success: true, meta: {} };
        },
        async run() {
          const info = stmt.run(...(args as never[]));
          return { success: true, meta: info };
        },
      };
    },
    async batch(statements: Array<{ run(): Promise<unknown> }>) {
      const results: unknown[] = [];
      sqlite.exec("BEGIN IMMEDIATE");
      try {
        for (const s of statements) {
          results.push(await s.run());
        }
        sqlite.exec("COMMIT");
      } catch (err) {
        sqlite.exec("ROLLBACK");
        throw err;
      }
      return results;
    },
  } as unknown as D1Database;
}

async function createTestEnv(quotaBytes = "21474836480"): Promise<{
  env: Env;
  jwtPrivPem: string;
  agentPrivKey: CryptoKey;
  agentPubB64: string;
}> {
  const { privateKey, publicKey } = await generateKeyPair("EdDSA", { extractable: true });
  const jwtPrivPem = await exportPKCS8(privateKey);
  const jwtPubPem = await exportSPKI(publicKey);

  const agentKeys = (await crypto.subtle.generateKey("Ed25519", true, [
    "sign",
    "verify",
  ])) as CryptoKeyPair;
  const agentPubRaw = new Uint8Array(
    (await crypto.subtle.exportKey("raw", agentKeys.publicKey)) as ArrayBuffer
  );
  const agentPubB64 = btoa(String.fromCharCode(...agentPubRaw));

  const env: Env = {
    DB: createSqliteD1(),
    JWT_PRIVATE_KEY: jwtPrivPem,
    JWT_PUBLIC_KEY: jwtPubPem,
    QUOTA_BYTES: quotaBytes,
  };
  return { env, jwtPrivPem, agentPrivKey: agentKeys.privateKey, agentPubB64 };
}

async function signAgentRequest(
  privKey: CryptoKey,
  nodeId: string,
  ts: number,
  nonce: string,
  body: string
): Promise<Record<string, string>> {
  const bodyHash = await sha256Hex(body);
  const canonical = `POST\n/v1/agent/sync\n${ts}\n${nonce}\n${bodyHash}`;
  const sigBuf = await crypto.subtle.sign(
    "Ed25519",
    privKey,
    new TextEncoder().encode(canonical)
  );
  const sigB64 = btoa(String.fromCharCode(...new Uint8Array(sigBuf)));
  return {
    "Content-Type": "application/json",
    "X-Node": nodeId,
    "X-Ts": String(ts),
    "X-Nonce": nonce,
    "X-Sig": sigB64,
  };
}

describe("API security & control-plane regressions", () => {
  it("handles duplicate usage events idempotently without double counting", async () => {
    const { env, agentPrivKey, agentPubB64 } = await createTestEnv("10000");
    const now = Math.floor(Date.now() / 1000);
    const pubKey = "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAE=";

    await env.DB.prepare(
      "INSERT INTO users (id, email, provider, provider_sub, status, created_at) VALUES ('u1', 'a@test', 'google', 'g1', 'active', ?1)"
    ).bind(now).run();
    await env.DB.prepare(
      "INSERT INTO devices (id, user_id, public_key, platform, created_at) VALUES ('d1', 'u1', ?1, 'linux', ?2)"
    ).bind(pubKey, now).run();
    await env.DB.prepare(
      "INSERT INTO nodes (id, region, endpoint, public_key, agent_key, last_seen, load, seq) VALUES ('n1', 'ap-mumbai', '1.2.3.4', 'nodepub', ?1, ?2, 0.1, 0)"
    ).bind(agentPubB64, now).run();
    await env.DB.prepare(
      "INSERT INTO leases (node_id, ip, device_id, expires_at) VALUES ('n1', '10.8.0.2', 'd1', ?1)"
    ).bind(now + 3600).run();

    const body = JSON.stringify({
      seq: 1,
      load: 0.2,
      usage: [{ publicKey: pubKey, rx: 400, tx: 600 }],
    });

    const headers1 = await signAgentRequest(agentPrivKey, "n1", now, "nonce-1", body);
    const res1 = await app.request("/v1/agent/sync", { method: "POST", headers: headers1, body }, env);
    expect(res1.status).toBe(200);
    const json1 = (await res1.json()) as { ackSeq: number; applied: boolean; peers: unknown[] };
    expect(json1.ackSeq).toBe(1);
    expect(json1.applied).toBe(true);
    expect(json1.peers).toHaveLength(1);

    // Duplicate seq=1 with fresh nonce must not double-count usage.
    const headers2 = await signAgentRequest(agentPrivKey, "n1", now, "nonce-2", body);
    const res2 = await app.request("/v1/agent/sync", { method: "POST", headers: headers2, body }, env);
    expect(res2.status).toBe(200);
    const json2 = (await res2.json()) as { ackSeq: number; applied: boolean; reason?: string };
    expect(json2.ackSeq).toBe(1);
    expect(json2.applied).toBe(false);
    expect(json2.reason).toBe("duplicate");

    const month = new Date(now * 1000).toISOString().slice(0, 7);
    const usage = await env.DB.prepare("SELECT bytes FROM usage_month WHERE user_id = 'u1' AND month = ?1")
      .bind(month)
      .first<{ bytes: number }>();
    expect(usage?.bytes).toBe(1000);
  });

  it("ignores stale usage sequence and revokes over-quota peer in the same sync", async () => {
    const { env, agentPrivKey, agentPubB64 } = await createTestEnv("1500");
    const now = Math.floor(Date.now() / 1000);
    const pubKey = "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAE=";

    await env.DB.prepare(
      "INSERT INTO users (id, email, provider, provider_sub, status, created_at) VALUES ('u1', 'a@test', 'google', 'g1', 'active', ?1)"
    ).bind(now).run();
    await env.DB.prepare(
      "INSERT INTO devices (id, user_id, public_key, platform, created_at) VALUES ('d1', 'u1', ?1, 'linux', ?2)"
    ).bind(pubKey, now).run();
    await env.DB.prepare(
      "INSERT INTO nodes (id, region, endpoint, public_key, agent_key, last_seen, load, seq) VALUES ('n1', 'ap-mumbai', '1.2.3.4', 'nodepub', ?1, ?2, 0.1, 5)"
    ).bind(agentPubB64, now).run();
    await env.DB.prepare(
      "INSERT INTO leases (node_id, ip, device_id, expires_at) VALUES ('n1', '10.8.0.2', 'd1', ?1)"
    ).bind(now + 3600).run();

    // Stale seq=3 < node.seq=5 must not apply usage.
    const staleBody = JSON.stringify({
      seq: 3,
      load: 0.1,
      usage: [{ publicKey: pubKey, rx: 1000, tx: 1000 }],
    });
    const staleHeaders = await signAgentRequest(agentPrivKey, "n1", now, "nonce-stale", staleBody);
    const staleRes = await app.request("/v1/agent/sync", { method: "POST", headers: staleHeaders, body: staleBody }, env);
    expect(staleRes.status).toBe(200);
    const staleJson = (await staleRes.json()) as { ackSeq: number; applied: boolean; reason?: string; peers: unknown[] };
    expect(staleJson.ackSeq).toBe(5);
    expect(staleJson.applied).toBe(false);
    expect(staleJson.reason).toBe("stale_sequence");
    expect(staleJson.peers).toHaveLength(1);

    // Fresh seq=6 pushing usage to 2000 >= quota (1500) must immediately omit peer.
    const overBody = JSON.stringify({
      seq: 6,
      load: 0.2,
      usage: [{ publicKey: pubKey, rx: 1000, tx: 1000 }],
    });
    const overHeaders = await signAgentRequest(agentPrivKey, "n1", now, "nonce-over", overBody);
    const overRes = await app.request("/v1/agent/sync", { method: "POST", headers: overHeaders, body: overBody }, env);
    expect(overRes.status).toBe(200);
    const overJson = (await overRes.json()) as { ackSeq: number; applied: boolean; peers: unknown[] };
    expect(overJson.ackSeq).toBe(6);
    expect(overJson.applied).toBe(true);
    expect(overJson.peers).toHaveLength(0);
  });

  it("handles concurrent IP allocation for the same device without failing", async () => {
    const { env, agentPubB64 } = await createTestEnv();
    const now = Math.floor(Date.now() / 1000);

    await env.DB.prepare(
      "INSERT INTO users (id, email, provider, provider_sub, status, created_at) VALUES ('u1', 'a@test', 'google', 'g1', 'active', ?1)"
    ).bind(now).run();
    await env.DB.prepare(
      "INSERT INTO devices (id, user_id, public_key, platform, created_at) VALUES ('d1', 'u1', 'AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAE=', 'android', ?1)"
    ).bind(now).run();
    await env.DB.prepare(
      "INSERT INTO nodes (id, region, endpoint, public_key, agent_key, last_seen, load, seq) VALUES ('n1', 'ap-mumbai', '1.2.3.4', 'nodepub', ?1, ?2, 0.1, 0)"
    ).bind(agentPubB64, now).run();

    // Force an actual race where two callers pass the initial SELECT before either INSERT commits.
    let selectHits = 0;
    const realPrepare = env.DB.prepare.bind(env.DB);
    const racingDb = {
      prepare(sql: string) {
        const prepared = realPrepare(sql);
        return {
          bind(...params: unknown[]) {
            prepared.bind(...params);
            return {
              async first<T>() {
                if (sql.startsWith("SELECT ip FROM leases WHERE node_id = ?1 AND device_id = ?2")) {
                  selectHits++;
                  if (selectHits <= 2) {
                    // Simulate both concurrent requests missing the initial SELECT.
                    return null;
                  }
                }
                return prepared.first<T>();
              },
              all: () => prepared.all(),
              run: () => prepared.run(),
            };
          },
        };
      },
    } as unknown as D1Database;

    const [lease1, lease2] = await Promise.all([
      allocateLeaseIp(racingDb, "n1", "d1", now),
      allocateLeaseIp(racingDb, "n1", "d1", now + 5),
    ]);

    expect(lease1).not.toBeNull();
    expect(lease2).not.toBeNull();
    expect(lease1?.ip).toBe("10.8.0.2");
    expect(lease2?.ip).toBe("10.8.0.2");
  });

  it("blocks suspended user with an existing access token across protected routes", async () => {
    const { env, jwtPrivPem } = await createTestEnv();
    const now = Math.floor(Date.now() / 1000);

    await env.DB.prepare(
      "INSERT INTO users (id, email, provider, provider_sub, status, created_at) VALUES ('u_susp', 's@test', 'google', 'gs', 'suspended', ?1)"
    ).bind(now).run();

    const token = await accessToken(jwtPrivPem, "u_susp");
    const headers = { Authorization: `Bearer ${token}` };

    const nodesRes = await app.request("/v1/nodes", { headers }, env);
    expect(nodesRes.status).toBe(403);
    expect(((await nodesRes.json()) as { error: { code: string } }).error.code).toBe("account_suspended");

    const devRes = await app.request(
      "/v1/devices",
      {
        method: "POST",
        headers: { ...headers, "Content-Type": "application/json" },
        body: JSON.stringify({
          publicKey: "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAE=",
          platform: "android",
        }),
      },
      env
    );
    expect(devRes.status).toBe(403);
    expect(((await devRes.json()) as { error: { code: string } }).error.code).toBe("account_suspended");
  });

  it("blocks suspended user attempting token refresh and revokes token family", async () => {
    const { env } = await createTestEnv();
    const now = Math.floor(Date.now() / 1000);
    const refreshTok = "raw-refresh-token-for-suspended-user";
    const refreshHash = await sha256Hex(refreshTok);

    await env.DB.prepare(
      "INSERT INTO users (id, email, provider, provider_sub, status, created_at) VALUES ('u_susp', 's@test', 'google', 'gs', 'suspended', ?1)"
    ).bind(now).run();
    await env.DB.prepare(
      "INSERT INTO refresh_tokens (hash, user_id, family, expires_at, used_at) VALUES (?1, 'u_susp', 'fam_1', ?2, NULL)"
    ).bind(refreshHash, now + 3600).run();

    const res = await app.request(
      "/v1/auth/refresh",
      {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ refreshToken: refreshTok }),
      },
      env
    );
    expect(res.status).toBe(403);
    expect(((await res.json()) as { error: { code: string } }).error.code).toBe("account_suspended");

    const remaining = await env.DB.prepare("SELECT COUNT(*) as cnt FROM refresh_tokens WHERE family = 'fam_1'")
      .first<{ cnt: number }>();
    expect(remaining?.cnt).toBe(0);
  });

  it("revokes an active device with lease without foreign-key constraint failure and drops peer on next sync", async () => {
    const { env, jwtPrivPem, agentPrivKey, agentPubB64 } = await createTestEnv();
    const now = Math.floor(Date.now() / 1000);

    await env.DB.prepare(
      "INSERT INTO users (id, email, provider, provider_sub, status, created_at) VALUES ('u_rev', 'rev@test', 'github', 'gh_rev', 'active', ?1)"
    ).bind(now).run();
    await env.DB.prepare(
      "INSERT INTO nodes (id, region, endpoint, public_key, agent_key, last_seen, load, seq) VALUES ('n1', 'lab-local', '10.99.0.10', 'WG_NODE_PUB_KEY_123456789012345678901234567=', ?1, ?2, 0.1, 0)"
    ).bind(agentPubB64, now).run();

    const token = await accessToken(jwtPrivPem, "u_rev");
    const devRes = await app.request(
      "/v1/devices",
      {
        method: "POST",
        headers: {
          Authorization: `Bearer ${token}`,
          "Content-Type": "application/json",
        },
        body: JSON.stringify({
          publicKey: "HIicyczMjvvo5GZxNGN+TmoCF2Lj7HTEKYze25JJ2Ho=",
          platform: "linux",
        }),
      },
      env
    );
    expect(devRes.status).toBe(201);
    const { id: deviceId } = (await devRes.json()) as { id: string };

    const sessRes = await app.request(
      "/v1/sessions",
      {
        method: "POST",
        headers: {
          Authorization: `Bearer ${token}`,
          "Content-Type": "application/json",
        },
        body: JSON.stringify({ deviceId, nodeId: "n1" }),
      },
      env
    );
    expect(sessRes.status).toBe(200);

    const delRes = await app.request(
      `/v1/devices/${deviceId}`,
      {
        method: "DELETE",
        headers: { Authorization: `Bearer ${token}` },
      },
      env
    );
    expect(delRes.status).toBe(200);

    const retrySess = await app.request(
      "/v1/sessions",
      {
        method: "POST",
        headers: {
          Authorization: `Bearer ${token}`,
          "Content-Type": "application/json",
        },
        body: JSON.stringify({ deviceId, nodeId: "n1" }),
      },
      env
    );
    expect(retrySess.status).toBe(400);

    const body = JSON.stringify({ seq: 1, load: 0.1, usage: [] });
    const headers = await signAgentRequest(agentPrivKey, "n1", now, "rev-nonce-1", body);
    const syncRes = await app.request("/v1/agent/sync", { method: "POST", headers, body }, env);
    expect(syncRes.status).toBe(200);
    const syncJson = (await syncRes.json()) as { peers: unknown[] };
    expect(syncJson.peers).toEqual([]);
  });
});
