import { describe, expect, it } from "vitest";
import { createRequire } from "node:module";
import { readFileSync } from "node:fs";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";
import { exportPKCS8, exportSPKI, generateKeyPair } from "jose";
import app from "../src/index";
import { accessToken, sha256Hex } from "../src/lib/jwt";
import type { Env } from "../src/types";

const { DatabaseSync } = createRequire(import.meta.url)("node:sqlite");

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

async function createEnv(): Promise<{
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
    ENROLL_ADMIN_TOKEN: "test-admin-enrollment-secret",
    QUOTA_BYTES: "21474836480",
  };
  return { env, jwtPrivPem, agentPrivKey: agentKeys.privateKey, agentPubB64 };
}

describe("Infra node enrollment, key rotation, health & removal", () => {
  it("requires valid admin token for node enrollment and validates keys", async () => {
    const { env, agentPubB64 } = await createEnv();
    const wgPub = "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAE=";

    // Missing/wrong token -> 401.
    const unauth = await app.request(
      "/v1/admin/nodes",
      {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({
          id: "n1",
          region: "ap-mumbai",
          endpoint: "198.51.100.10",
          publicKey: wgPub,
          agentKey: agentPubB64,
        }),
      },
      env
    );
    expect(unauth.status).toBe(401);

    // Invalid all-zero WG key -> 400.
    const badKey = await app.request(
      "/v1/admin/nodes",
      {
        method: "POST",
        headers: {
          "Content-Type": "application/json",
          Authorization: "Bearer test-admin-enrollment-secret",
        },
        body: JSON.stringify({
          id: "n1",
          region: "ap-mumbai",
          endpoint: "198.51.100.10",
          publicKey: "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=",
          agentKey: agentPubB64,
        }),
      },
      env
    );
    expect(badKey.status).toBe(400);

    // Valid enrollment -> 201.
    const ok = await app.request(
      "/v1/admin/nodes",
      {
        method: "POST",
        headers: {
          "Content-Type": "application/json",
          Authorization: "Bearer test-admin-enrollment-secret",
        },
        body: JSON.stringify({
          id: "n1",
          region: "ap-mumbai",
          endpoint: "198.51.100.10",
          publicKey: wgPub,
          agentKey: agentPubB64,
        }),
      },
      env
    );
    expect(ok.status).toBe(201);
  });

  it("excludes unhealthy node (simulated node-agent failure) from new sessions", async () => {
    const { env, jwtPrivPem, agentPubB64 } = await createEnv();
    const now = Math.floor(Date.now() / 1000);
    const wgPub = "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAE=";

    await env.DB.prepare(
      "INSERT INTO users (id, email, provider, provider_sub, status, created_at) VALUES ('u1', 'a@test', 'google', 'g1', 'active', ?1)"
    ).bind(now).run();
    await env.DB.prepare(
      "INSERT INTO devices (id, user_id, public_key, platform, created_at) VALUES ('d1', 'u1', ?1, 'linux', ?2)"
    ).bind(wgPub, now).run();
    // Simulate node-agent down for 120s (> 60s healthy window).
    await env.DB.prepare(
      "INSERT INTO nodes (id, region, endpoint, public_key, agent_key, last_seen, load, seq) VALUES ('n1', 'ap-mumbai', '198.51.100.10', ?1, ?2, ?3, 0.1, 1)"
    ).bind(wgPub, agentPubB64, now - 120).run();

    const token = await accessToken(jwtPrivPem, "u1", "d1");
    const sessRes = await app.request(
      "/v1/sessions",
      {
        method: "POST",
        headers: {
          "Content-Type": "application/json",
          Authorization: `Bearer ${token}`,
        },
        body: JSON.stringify({ deviceId: "d1", nodeId: "n1" }),
      },
      env
    );
    expect(sessRes.status).toBe(503);
    expect(((await sessRes.json()) as { error: { code: string } }).error.code).toBe("no_capacity");

    const healthRes = await app.request("/health", {}, env);
    expect(healthRes.status).toBe(200);
    const healthJson = (await healthRes.json()) as { nodesTotal: number; nodesHealthy: number };
    expect(healthJson.nodesTotal).toBe(1);
    expect(healthJson.nodesHealthy).toBe(0);
  });

  it("rotates node agent_key (rejecting old key) and supports clean node removal", async () => {
    const { env, agentPrivKey, agentPubB64 } = await createEnv();
    const now = Math.floor(Date.now() / 1000);
    const wgPub = "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAE=";

    await app.request(
      "/v1/admin/nodes",
      {
        method: "POST",
        headers: {
          "Content-Type": "application/json",
          Authorization: "Bearer test-admin-enrollment-secret",
        },
        body: JSON.stringify({
          id: "n1",
          region: "ap-mumbai",
          endpoint: "198.51.100.10",
          publicKey: wgPub,
          agentKey: agentPubB64,
        }),
      },
      env
    );

    // Rotate to a new Ed25519 agent key.
    const newKeys = (await crypto.subtle.generateKey("Ed25519", true, [
      "sign",
      "verify",
    ])) as CryptoKeyPair;
    const newPubRaw = new Uint8Array(
      (await crypto.subtle.exportKey("raw", newKeys.publicKey)) as ArrayBuffer
    );
    const newPubB64 = btoa(String.fromCharCode(...newPubRaw));

    const rotRes = await app.request(
      "/v1/admin/nodes/n1/rotate-key",
      {
        method: "POST",
        headers: {
          "Content-Type": "application/json",
          Authorization: "Bearer test-admin-enrollment-secret",
        },
        body: JSON.stringify({ agentKey: newPubB64 }),
      },
      env
    );
    expect(rotRes.status).toBe(200);

    // Old agent key signature must now fail with 401.
    const syncBody = JSON.stringify({ seq: 1, load: 0.1, usage: [] });
    const bodyHash = await sha256Hex(syncBody);
    const canonical = `POST\n/v1/agent/sync\n${now}\nnonce-rot\n${bodyHash}`;
    const oldSig = btoa(
      String.fromCharCode(
        ...new Uint8Array(
          await crypto.subtle.sign("Ed25519", agentPrivKey, new TextEncoder().encode(canonical))
        )
      )
    );
    const rejectedSync = await app.request(
      "/v1/agent/sync",
      {
        method: "POST",
        headers: {
          "Content-Type": "application/json",
          "X-Node": "n1",
          "X-Ts": String(now),
          "X-Nonce": "nonce-rot",
          "X-Sig": oldSig,
        },
        body: syncBody,
      },
      env
    );
    expect(rejectedSync.status).toBe(401);

    // Node removal cleans up node record.
    const delRes = await app.request(
      "/v1/admin/nodes/n1",
      {
        method: "DELETE",
        headers: { Authorization: "Bearer test-admin-enrollment-secret" },
      },
      env
    );
    expect(delRes.status).toBe(200);
    const nodeRow = await env.DB.prepare("SELECT id FROM nodes WHERE id = 'n1'").first();
    expect(nodeRow).toBeNull();
  });
});
