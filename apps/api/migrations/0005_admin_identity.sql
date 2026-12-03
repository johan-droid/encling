-- apps/api/migrations/0005_admin_identity.sql
-- Authenticated administrator identities for audit attribution.
--
-- Each row is one administrator credential. Only the SHA-256 hash of the bearer
-- token is stored; the raw token is never persisted, logged, or written to
-- audit_log. `audit_log.actor` therefore holds a stable administrator id, never
-- a generic string such as 'admin' and never the credential itself.
CREATE TABLE admins (
  id TEXT PRIMARY KEY,
  token_hash TEXT NOT NULL UNIQUE,
  status TEXT NOT NULL DEFAULT 'active',
  created_at INTEGER NOT NULL
);

-- Every audit row records the outcome of the attempted action and a correlation
-- id that ties it to the request/response the operator can quote in a report.
ALTER TABLE audit_log ADD COLUMN outcome TEXT NOT NULL DEFAULT 'applied';
ALTER TABLE audit_log ADD COLUMN correlation_id TEXT;

CREATE INDEX idx_audit_log_actor ON audit_log(actor, created_at);
CREATE INDEX idx_audit_log_correlation ON audit_log(correlation_id);
