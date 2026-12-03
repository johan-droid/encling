export type AuditOutcome = "applied" | "noop" | "rejected";

/** Detail keys that could carry credentials or key material. */
const FORBIDDEN_DETAIL_KEY = /(token|secret|key|password|authorization|credential|verifier)/i;
const MAX_DETAIL_KEYS = 8;
const MAX_DETAIL_STRING = 128;

/**
 * Drops credential-shaped keys and truncates free text so an audit row can never
 * become a secret store. Returns null when nothing survives sanitisation.
 */
export function sanitizeAuditDetail(
  detail: Record<string, unknown> | undefined
): string | null {
  if (!detail) return null;
  const safe: Record<string, string | number | boolean> = {};
  for (const [rawKey, value] of Object.entries(detail)) {
    if (FORBIDDEN_DETAIL_KEY.test(rawKey)) continue;
    if (typeof value === "string") {
      safe[rawKey] = value.slice(0, MAX_DETAIL_STRING);
    } else if (typeof value === "number" || typeof value === "boolean") {
      safe[rawKey] = value;
    } else {
      continue;
    }
    if (Object.keys(safe).length >= MAX_DETAIL_KEYS) break;
  }
  return Object.keys(safe).length > 0 ? JSON.stringify(safe) : null;
}

export interface AuditEvent {
  /** Stable authenticated principal id (administrator or device owner). */
  actor: string;
  action: string;
  target: string;
  outcome: AuditOutcome;
  /** Correlation id echoed to the caller; never derived from a credential. */
  correlationId: string;
  detail?: Record<string, unknown>;
}

/**
 * Builds the audit INSERT. Always push this statement into the same `DB.batch()`
 * as the state change it describes: D1 runs a batch as one transaction, so the
 * audit row and the state change either both commit or both roll back.
 */
export function auditStatement(db: D1Database, event: AuditEvent, now: number) {
  return db
    .prepare(
      `INSERT INTO audit_log (actor, action, target, detail, created_at, outcome, correlation_id)
       VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7)`
    )
    .bind(
      event.actor,
      event.action,
      event.target,
      sanitizeAuditDetail(event.detail),
      now,
      event.outcome,
      event.correlationId
    );
}
