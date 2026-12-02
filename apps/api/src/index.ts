import { Hono } from "hono";
import type { AppContext } from "./types";
import { authRoutes } from "./routes/auth";
import { deviceRoutes } from "./routes/devices";
import { nodeRoutes, sessionRoutes } from "./routes/nodes";
import { agentRoutes } from "./routes/agent";
import { adminRoutes } from "./routes/admin";

const app = new Hono<AppContext>();

app.get("/health", async (c) => {
  if (!c.env?.DB) {
    return c.json({ ok: true });
  }
  const now = Math.floor(Date.now() / 1000);
  const row = await c.env.DB.prepare(
    "SELECT COUNT(*) as total, COALESCE(SUM(CASE WHEN last_seen IS NOT NULL AND (?1 - last_seen) <= 60 THEN 1 ELSE 0 END), 0) as healthy FROM nodes"
  )
    .bind(now)
    .first<{ total: number; healthy: number }>();

  return c.json({
    ok: true,
    nodesTotal: row?.total ?? 0,
    nodesHealthy: row?.healthy ?? 0,
  });
});

app.route("/v1/auth", authRoutes);
app.route("/v1/devices", deviceRoutes);
app.route("/v1/nodes", nodeRoutes);
app.route("/v1/sessions", sessionRoutes);
app.route("/v1/agent", agentRoutes);
app.route("/v1/admin", adminRoutes);

export default app;
