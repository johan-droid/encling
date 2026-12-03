-- apps/api/migrations/0004_audit.sql
-- Append-only audit trail for sensitive control-plane actions.
-- NEVER store tokens, keys, or other secrets in this table.
CREATE TABLE audit_log (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  actor TEXT NOT NULL,
  action TEXT NOT NULL,
  target TEXT NOT NULL,
  detail TEXT,
  created_at INTEGER NOT NULL
);

CREATE INDEX idx_audit_log_target ON audit_log(target, created_at);
CREATE INDEX idx_audit_log_created ON audit_log(created_at);
