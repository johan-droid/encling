-- apps/api/migrations/0003_security_remediation.sql
CREATE TABLE agent_usage_events (
  node_id TEXT NOT NULL REFERENCES nodes(id),
  seq INTEGER NOT NULL,
  applied_at INTEGER NOT NULL,
  PRIMARY KEY(node_id, seq)
);
