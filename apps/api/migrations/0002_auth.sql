-- apps/api/migrations/0002_auth.sql
CREATE TABLE oauth_state (
  state TEXT PRIMARY KEY,
  app_challenge TEXT NOT NULL,
  redirect TEXT NOT NULL,
  provider_verifier TEXT NOT NULL,
  invite TEXT,
  expires_at INTEGER NOT NULL
);

CREATE TABLE auth_codes (
  hash TEXT PRIMARY KEY,
  user_id TEXT NOT NULL,
  app_challenge TEXT NOT NULL,
  expires_at INTEGER NOT NULL
);

CREATE TABLE invites (
  code TEXT PRIMARY KEY,
  used_by TEXT,
  expires_at INTEGER NOT NULL
);

CREATE TABLE agent_nonces (
  node_id TEXT NOT NULL,
  nonce TEXT NOT NULL,
  ts INTEGER NOT NULL,
  PRIMARY KEY(node_id, nonce)
);

CREATE UNIQUE INDEX lease_device ON leases(node_id, device_id);
