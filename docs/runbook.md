# Encling Operations Runbook

| Problem | Action |
|---|---|
| **Node down** | Mark unhealthy, move users to another region, rebuild VM from `infra/cloud-init.yaml` |
| **API down or quota hit** | Existing WireGuard leases continue until expiry; no new sessions; check D1/Worker usage |
| **Key leaked** | Rotate `JWT_PRIVATE_KEY` / `kid`, revoke refresh token families in D1 |
| **Abuse report** | Set `users.status = 'suspended'`, record action, respond to reporter |
| **Security incident** | Contain, preserve evidence, report to CERT-In within 6 hours if applicable |

## Phase 7 Beta Launch Commands
1. **Generate JWT & Node Agent Keys**:
   ```bash
   node infra/gen-keys.mjs
   ```
2. **Deploy Control Plane API**:
   ```bash
   cd apps/api
   npx wrangler d1 migrations apply encling --remote
   npx wrangler secret put JWT_PRIVATE_KEY
   npx wrangler secret put JWT_PUBLIC_KEY
   npx wrangler deploy
   ```
3. **Generate & Seed 20 Beta Invites**:
   ```bash
   node infra/beta-invites.mjs 20 30 > /tmp/invites.sql
   cd apps/api && npx wrangler d1 execute encling --remote --file=/tmp/invites.sql
   ```
4. **Enroll a Node**:
   ```sql
   INSERT INTO nodes (id, region, endpoint, public_key, agent_key, last_seen, load, seq)
   VALUES ('n1', 'ap-mumbai', '<NODE_PUBLIC_IP>', '<WG_SERVER_PUBKEY>', '<AGENT_PUBKEY_B64>', 0, 0.0, 0);
   ```

## Routine Drills
- **Backup & Restore**: Run `./infra/d1-backup.sh` on a schedule and verify the local restore succeeds.
- **Missed Sync Alert** (alert when a node misses 4 syncs = 60s):
  ```sql
  SELECT id, region, last_seen FROM nodes WHERE last_seen < unixepoch() - 60;
  ```
