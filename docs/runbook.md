# Encling Operations Runbook

## Environment Separation
Encling separates **development**, **staging**, and **production** resources (`apps/api/wrangler.toml`):
- **Development**: local Wrangler D1 (`encling`) + local/staging test VM; never uses production keys or billing.
- **Staging**: `encling-api-staging` Worker + `encling-staging` D1 + dedicated staging VM; used for reboot/leak/load tests before production changes.
- **Production**: `encling-api-production` Worker + `encling-production` D1 + dedicated Linux WireGuard exit nodes (`Ubuntu 24.04 LTS`). Workers act strictly as the control plane and **never** substitute for a VPN data-plane VM.

## Supported Node OS & Provisioning (Ubuntu 24.04 LTS)
1. Bootstrap the base VM with `infra/cloud-init.yaml` (sets `net.ipv4.ip_forward=1`, `net.ipv6.conf.all.forwarding=0`, key-only SSH).
2. Copy the compiled `encling-node-agent` binary to `/usr/local/bin/encling-node-agent` (`chmod 0755`).
3. Run reproducible provisioning (auto-discovers external NIC, generates `0600` WireGuard & agent keys, validates `nftables` + `Unbound`, enables restricted `encling-agent.service`, and runs `infra/verify-node.sh`):
   ```bash
   sudo ENCLING_NODE_ID=n1 ENCLING_API_URL=https://api.encling.app ./infra/provision-node.sh
   ```
4. Enroll the node via authenticated API (`POST /v1/admin/nodes` with `ENROLL_ADMIN_TOKEN`):
   ```bash
   ./infra/enroll-node.sh n1 ap-mumbai <NODE_PUBLIC_IP>
   ```

## Health Checks & Bandwidth Measurement
- **Node VM checks**: `sudo ./infra/verify-node.sh` verifies `ip_forward=1`, `wg0` transfer counters (`wg show wg0 transfer`), `nft -c -f /etc/nftables.conf`, `unbound-checkconf` + `dig @10.8.0.1`, restricted `encling-agent.service` capabilities, and `0600` key permissions.
- **Control Plane checks**:
  - `GET /health` reports `{ ok, nodesTotal, nodesHealthy }`.
  - `GET /v1/admin/nodes/:id/health` reports `{ healthy, lastSeen, load, seq, activeLeases, monthlyEgressBytes }`.
  - Any node missing 4 syncs (`> 60s`) is automatically marked unhealthy and excluded from `POST /v1/sessions` (`503 no_capacity`).

## Backup, Recovery, Node Removal & Key Rotation
| Procedure | Action |
|---|---|
| **D1 Backup & Restore Drill** | Run `./infra/d1-backup.sh` on a schedule; it exports remote D1 and verifies restore into a temporary local D1 state. |
| **Node Recovery / Reboot** | On reboot, `wg-quick@wg0` starts first, `nftables`/`unbound` restore firewall & DNS, and `encling-agent.service` purges expired peers from `/var/lib/encling/agent-state.json` and reconciles active peers on its first sync. |
| **Node Removal** | Call `DELETE /v1/admin/nodes/:id` (with `ENROLL_ADMIN_TOKEN`) to purge leases, nonces, usage events, and node record, then decommission the VM. |
| **JWT Key Rotation** | Generate new Ed25519 keys via `node infra/gen-keys.mjs`, update Worker secrets (`JWT_PRIVATE_KEY` / `JWT_PUBLIC_KEY`), and revoke compromised `refresh_tokens` families in D1. |
| **Node Key Rotation** | Generate a new `/etc/encling/agent.key` or `/etc/wireguard/server.key` (`0600`), restart `encling-agent` / `wg-quick@wg0`, and call `POST /v1/admin/nodes/:id/rotate-key`. |
| **Node Down / Abuse / Incident** | Remove/reprovision node from `infra/cloud-init.yaml`; suspend abusive accounts (`users.status = 'suspended'`); preserve evidence & report incidents within legal windows (e.g., 6h CERT-In if applicable). |
