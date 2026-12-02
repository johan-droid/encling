import { Hono } from "hono";
import type { AppContext } from "./types";
import { authRoutes } from "./routes/auth";
import { deviceRoutes } from "./routes/devices";
import { nodeRoutes, sessionRoutes } from "./routes/nodes";
import { agentRoutes } from "./routes/agent";

const app = new Hono<AppContext>();

app.get("/health", (c) => c.json({ ok: true }));

app.route("/v1/auth", authRoutes);
app.route("/v1/devices", deviceRoutes);
app.route("/v1/nodes", nodeRoutes);
app.route("/v1/sessions", sessionRoutes);
app.route("/v1/agent", agentRoutes);

export default app;
