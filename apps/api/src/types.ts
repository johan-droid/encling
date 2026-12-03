export interface Env {
  DB: D1Database;
  JWT_PRIVATE_KEY: string;
  JWT_PUBLIC_KEY: string;
  ENROLL_ADMIN_TOKEN?: string;
  GOOGLE_CLIENT_ID?: string;
  GOOGLE_CLIENT_SECRET?: string;
  GITHUB_CLIENT_ID?: string;
  GITHUB_CLIENT_SECRET?: string;
  QUOTA_BYTES: string;
  AUTH_RATE_LIMITER?: RateLimit;
  SESSION_RATE_LIMITER?: RateLimit;
}

export interface Variables {
  userId: string;
  deviceId?: string;
  /** Verified administrator identity; only set by `requireAdmin`. */
  adminId?: string;
  /** Request correlation id echoed as `X-Correlation-Id` and stored with audit rows. */
  correlationId: string;
}

export interface RateLimit {
  limit(options: { key: string }): Promise<{ success: boolean }>;
}

export type AppContext = {
  Bindings: Env;
  Variables: Variables;
};
