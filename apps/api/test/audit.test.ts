import { describe, expect, it } from "vitest";
import { exportPKCS8, exportSPKI, generateKeyPair } from "jose";
import app from "../src/index";
import { accessToken, sha256Hex } from "../src/lib/jwt";
import type { Env } from "../src/types";
import { createSqliteD1 } from "./harness";

const BOOTSTRAP_ADMIN_TOKEN = "bootstrap-admin-enrollment-secret-0123456789ab";
const WG_PUB = "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAE=";

async function createEnv(): Promise<{ env: Env; jwtPrivPem: string }> {
  const { privateKey, publicKey } = await generateKeyPair("EdDSA", { extractable: true });
  const jwtPrivPem = await exportPKCS8(privateKey);
  const jwtPubPem = await exportSPKI(publicKey);

  const env: Env = {
    DB: createSqliteD1(),
    JWT_PRIVATE_KEY: jwtPrivPem,
    JWT_PUBLIC_KEY: jwtPubPem,
    ENROLL_ADMIN_TOKEN: BOOTSTRAP_ADMIN_TOKEN,
    QUOTA_BYTES: "21474836480",
  };
  return { env, jwtPrivPem };
}

async function insertUser(env: Env, id: string, status = "active") {
  const now = Math.floor(Date.now() / 1000);
  await env.DB.prepare(
    "INSERT INTO users (id, email, provider, provider_sub, status, created_at) VALUES (?1, ?2, 'google', ?3, ?4, ?5)"
  )
    .bind(id, `${id}@test`, `sub_${id}`, status, now)
    .run();
}

async function auditRows(env: Env) {
  const rows = await env.DB.prepare(
    "SELECT actor, action, target, detail, outcome, correlation_id, created_at FROM audit_log ORDER BY id"
  ).all<{
    actor: string;
    action: string;
    target: string;
    detail: string | null;
    outcome: string;
    correlation_id: string | null;
    created_at: number;
  }>();
  return rows.results ?? [];
}

function adminHeaders(token: string) {
  return { Authorization: `Bearer ${token}`, "Content-Type": "application/json" };
}

async function provisionAdmin(env: Env, id: string, token: string) {
  const res = await app.request(
    "/v1/admin/admins",
    {
      method: "POST",
      headers: adminHeaders(BOOTSTRAP_ADMIN_TOKEN),
      body: JSON.stringify({ id, token }),
    },
    env
  );
  expect(res.status).toBe(201);
}

async function setUserStatus(env: Env, token: string, userId: string, status: string) {
  return app.request(
    `/v1/admin/users/${userId}/status`,
    { method: "POST", headers: adminHeaders(token), body: JSON.stringify({ status }) },
    env
  );
}

describe("API administrator identity, audit attribution & authorization", () => {
  it("rejects missing and non-admin credentials before any state change or audit row", async () => {
    const { env, jwtPrivPem } = await createEnv();
    await insertUser(env, "u1");

    const missing = await app.request(
      "/v1/admin/users/u1/status",
      {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ status: "suspended" }),
      },
      env
    );
    expect(missing.status).toBe(401);

    // A perfectly valid end-user access token is not an administrator credential.
    const userToken = await accessToken(jwtPrivPem, "u1");
    const nonAdmin = await setUserStatus(env, userToken, "u1", "suspended");
    expect(nonAdmin.status).toBe(401);

    const unknownAdmin = await setUserStatus(env, "not-a-provisioned-admin-token-000", "u1", "suspended");
    expect(unknownAdmin.status).toBe(401);

    const user = await env.DB.prepare("SELECT status FROM users WHERE id = 'u1'").first<{
      status: string;
    }>();
    expect(user?.status).toBe("active");
    expect(await auditRows(env)).toHaveLength(0);
  });

  it("attributes suspension to a stable administrator identity with outcome and correlation id", async () => {
    const { env } = await createEnv();
    await insertUser(env, "u1");

    const res = await setUserStatus(env, BOOTSTRAP_ADMIN_TOKEN, "u1", "suspended");
    expect(res.status).toBe(200);

    const correlationId = res.headers.get("x-correlation-id");
    expect(correlationId).toMatch(/^[A-Za-z0-9_-]{8,64}$/);

    const rows = await auditRows(env);
    expect(rows).toHaveLength(1);
    const row = rows[0];
    expect(row.actor).not.toBe("admin");
    expect(row.actor).toMatch(/^adm_[0-9a-f]{24}$/);
    expect(row.action).toBe("user.status_change");
    expect(row.target).toBe("u1");
    expect(row.outcome).toBe("applied");
    expect(row.correlation_id).toBe(correlationId);
    expect(row.created_at).toBeGreaterThan(0);
    expect(JSON.parse(row.detail ?? "{}")).toEqual({ from: "active", to: "suspended" });

    // The credential itself must never reach an audit row.
    expect(JSON.stringify(row)).not.toContain(BOOTSTRAP_ADMIN_TOKEN);
  });

  it("attributes two distinct administrators to two distinct stable identities", async () => {
    const { env } = await createEnv();
    await insertUser(env, "u1");
    await insertUser(env, "u2");

    const firstToken = "admin-one-credential-0123456789abcdef";
    const secondToken = "admin-two-credential-fedcba9876543210";
    await provisionAdmin(env, "adm_alpha0001", firstToken);
    await provisionAdmin(env, "adm_beta00002", secondToken);

    expect((await setUserStatus(env, firstToken, "u1", "suspended")).status).toBe(200);
    expect((await setUserStatus(env, secondToken, "u2", "suspended")).status).toBe(200);

    const rows = await auditRows(env);
    const byTarget = new Map(rows.map((r) => [r.target, r]));
    expect(byTarget.get("u1")?.actor).toBe("adm_alpha0001");
    expect(byTarget.get("u2")?.actor).toBe("adm_beta00002");
    expect(byTarget.get("u1")?.actor).not.toBe(byTarget.get("u2")?.actor);
  });

  it("records a repeated status change as a no-op without changing state or duplicating audit", async () => {
    const { env } = await createEnv();
    await insertUser(env, "u1");

    expect((await setUserStatus(env, BOOTSTRAP_ADMIN_TOKEN, "u1", "suspended")).status).toBe(200);
    const repeat = await setUserStatus(env, BOOTSTRAP_ADMIN_TOKEN, "u1", "suspended");
    expect(repeat.status).toBe(200);
    expect(((await repeat.json()) as { changed: boolean }).changed).toBe(false);

    expect(await auditRows(env)).toHaveLength(1);
    const user = await env.DB.prepare("SELECT status FROM users WHERE id = 'u1'").first<{
      status: string;
    }>();
    expect(user?.status).toBe("suspended");
  });

  it("rolls back the state change when the audit transaction fails", async () => {
    const { env } = await createEnv();
    await insertUser(env, "u1");
    const now = Math.floor(Date.now() / 1000);
    await env.DB.prepare(
      "INSERT INTO refresh_tokens (hash, user_id, family, expires_at, used_at) VALUES ('h1', 'u1', 'fam', ?1, NULL)"
    )
      .bind(now + 3600)
      .run();

    // Force the third statement of the suspension batch (refresh-token deletion)
    // to fail: D1 batches are transactions, so the user update and the audit
    // insert must both roll back.
    await env.DB.prepare(
      "CREATE TRIGGER fail_refresh_delete BEFORE DELETE ON refresh_tokens BEGIN SELECT RAISE(ABORT, 'simulated failure'); END"
    ).run();

    const res = await setUserStatus(env, BOOTSTRAP_ADMIN_TOKEN, "u1", "suspended");
    expect(res.status).toBe(500);

    const user = await env.DB.prepare("SELECT status FROM users WHERE id = 'u1'").first<{
      status: string;
    }>();
    expect(user?.status).toBe("active");
    expect(await auditRows(env)).toHaveLength(0);
  });

  it("attributes device revocation to the authenticated owner instead of a generic admin string", async () => {
    const { env, jwtPrivPem } = await createEnv();
    await insertUser(env, "u1");
    const now = Math.floor(Date.now() / 1000);
    await env.DB.prepare(
      "INSERT INTO devices (id, user_id, public_key, platform, created_at) VALUES ('dev_1', 'u1', ?1, 'android', ?2)"
    )
      .bind(WG_PUB, now)
      .run();
    await env.DB.prepare(
      "INSERT INTO nodes (id, region, endpoint, public_key, agent_key, last_seen, load, seq) VALUES ('n1', 'ap-mumbai', '198.51.100.10', 'nodepub', 'agentkey', ?1, 0.1, 0)"
    )
      .bind(now)
      .run();
    await env.DB.prepare(
      "INSERT INTO leases (node_id, ip, device_id, expires_at) VALUES ('n1', '10.8.0.2', 'dev_1', ?1)"
    )
      .bind(now + 3600)
      .run();

    const token = await accessToken(jwtPrivPem, "u1");
    const res = await app.request(
      "/v1/devices/dev_1",
      { method: "DELETE", headers: { Authorization: `Bearer ${token}` } },
      env
    );
    expect(res.status).toBe(200);

    const rows = await auditRows(env);
    expect(rows).toHaveLength(1);
    expect(rows[0].actor).toBe("u1");
    expect(rows[0].action).toBe("device.revoke");
    expect(rows[0].target).toBe("dev_1");
    expect(rows[0].correlation_id).toBe(res.headers.get("x-correlation-id"));

    const leases = await env.DB.prepare("SELECT COUNT(*) as cnt FROM leases").first<{
      cnt: number;
    }>();
    expect(leases?.cnt).toBe(0);
  });

  it("records node administration with the administrator identity", async () => {
    const { env } = await createEnv();
    const agentKeys = (await crypto.subtle.generateKey("Ed25519", true, [
      "sign",
      "verify",
    ])) as CryptoKeyPair;
    const agentPub = btoa(
      String.fromCharCode(
        ...new Uint8Array((await crypto.subtle.exportKey("raw", agentKeys.publicKey)) as ArrayBuffer)
      )
    );

    const enroll = await app.request(
      "/v1/admin/nodes",
      {
        method: "POST",
        headers: adminHeaders(BOOTSTRAP_ADMIN_TOKEN),
        body: JSON.stringify({
          id: "n1",
          region: "ap-mumbai",
          endpoint: "198.51.100.10",
          publicKey: WG_PUB,
          agentKey: agentPub,
        }),
      },
      env
    );
    expect(enroll.status).toBe(201);

    const rotate = await app.request(
      "/v1/admin/nodes/n1/rotate-key",
      {
        method: "POST",
        headers: adminHeaders(BOOTSTRAP_ADMIN_TOKEN),
        body: JSON.stringify({ publicKey: WG_PUB }),
      },
      env
    );
    expect(rotate.status).toBe(200);

    const remove = await app.request(
      "/v1/admin/nodes/n1",
      { method: "DELETE", headers: adminHeaders(BOOTSTRAP_ADMIN_TOKEN) },
      env
    );
    expect(remove.status).toBe(200);

    const rows = await auditRows(env);
    expect(rows.map((r) => r.action)).toEqual(["node.enroll", "node.rotate_key", "node.remove"]);
    expect(new Set(rows.map((r) => r.actor)).size).toBe(1);
    for (const row of rows) {
      expect(row.actor).toMatch(/^adm_/);
      expect(row.target).toBe("n1");
      expect(row.outcome).toBe("applied");
      expect(row.correlation_id).toBeTruthy();
    }
    const node = await env.DB.prepare("SELECT id FROM nodes WHERE id = 'n1'").first();
    expect(node).toBeNull();
  });

  it("rejects weak administrator credentials and never persists or audits them", async () => {
    const { env } = await createEnv();

    const shortToken = await app.request(
      "/v1/admin/admins",
      {
        method: "POST",
        headers: adminHeaders(BOOTSTRAP_ADMIN_TOKEN),
        body: JSON.stringify({ id: "adm_weak00001", token: "too-short" }),
      },
      env
    );
    expect(shortToken.status).toBe(400);

    const badId = await app.request(
      "/v1/admin/admins",
      {
        method: "POST",
        headers: adminHeaders(BOOTSTRAP_ADMIN_TOKEN),
        body: JSON.stringify({ id: "admin", token: "a".repeat(40) }),
      },
      env
    );
    expect(badId.status).toBe(400);

    const admins = await env.DB.prepare("SELECT COUNT(*) as cnt FROM admins").first<{
      cnt: number;
    }>();
    expect(admins?.cnt).toBe(0);
    expect(await auditRows(env)).toHaveLength(0);
  });

  it("rejects a suspended administrator credential", async () => {
    const { env } = await createEnv();
    await insertUser(env, "u1");
    const now = Math.floor(Date.now() / 1000);
    const token = "suspended-admin-credential-0123456789ab";
    await env.DB.prepare(
      "INSERT INTO admins (id, token_hash, status, created_at) VALUES ('adm_suspended1', ?1, 'suspended', ?2)"
    )
      .bind(await sha256Hex(token), now)
      .run();

    const res = await setUserStatus(env, token, "u1", "suspended");
    expect(res.status).toBe(401);

    const user = await env.DB.prepare("SELECT status FROM users WHERE id = 'u1'").first<{
      status: string;
    }>();
    expect(user?.status).toBe("active");
    expect(await auditRows(env)).toHaveLength(0);
  });
});
