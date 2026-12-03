# Encling Operations Runbook

## Environment Separation
Encling separates **development**, **staging**, and **production** resources (`apps/api/wrangler.toml`):
- **Development**: local Wrangler D1 (`encling`) + isolated local VM lab; never uses production keys or billing.
- **Staging**: `encling-api-staging` Worker + `encling-staging` D1 + dedicated staging VM; used for reboot/leak/load tests before production changes.
- **Production**: `encling-api-production` Worker + `encling-production` D1 + dedicated Linux WireGuard exit nodes (`Ubuntu 24.04 LTS`). Workers act strictly as the control plane and **never** substitute for a VPN data-plane VM.

## Supported Toolchain & Node OS
- **Minimum Rust/Cargo**: `1.75.0` (all Rust crates ship `Cargo.lock` v3 for native Ubuntu 24.04 `cargo build --release --locked` reproducibility).
- **Control Plane**: Node `22+` / Wrangler `3.90+`.
- **Node OS**: Ubuntu 24.04 LTS.

## Node Provisioning & Enrollment
1. Bootstrap the base VM with `infra/cloud-init.yaml` (`net.ipv4.ip_forward=1`, `net.ipv6.conf.all.forwarding=0`, key-only SSH).
2. Install the compiled `encling-node-agent` binary to `/usr/local/bin/encling-node-agent` (`chmod 0755`).
3. Run provisioning (auto-discovers external NIC, generates `0600` WireGuard & agent keys, configures `nftables` + `unbound` with `ip-freebind: yes`, enables `encling-agent.service` bound to `wg-quick@wg0.service`, and runs `infra/verify-node.sh`):
   ```bash
   sudo ENCLING_NODE_ID=n1 ENCLING_API_URL=https://api.example.org ./infra/provision-node.sh
   ```
4. Enroll the node via authenticated API (`POST /v1/admin/nodes` with `ENROLL_ADMIN_TOKEN`):
   ```bash
   ENCLING_API_URL=https://api.example.org ./infra/enroll-node.sh n1 lab-region <NODE_PUBLIC_IP>
   ```

## Device Enrollment, Revocation & User Suspension
- **Device registration**: Authenticated client calls `POST /v1/devices` (`{ publicKey, platform }`) and `GET /v1/devices` to inspect registered keys.
- **Session lease**: `POST /v1/sessions` allocates a `/32` IP from `10.8.0.2–254`; `encling-node-agent` reconciles it onto `wg0` within 15 seconds.
- **Device revocation**: `DELETE /v1/devices/:id` deletes dependent `leases` first, then removes the device row; `encling-node-agent` drops the peer on the next sync.
- **User suspension**: `POST /v1/admin/users/:id/status` (`Authorization: Bearer <ENROLL_ADMIN_TOKEN>`, `{ "status": "suspended" | "active" }`) updates `users.status`, writes an `audit_log` entry, and revokes all `refresh_tokens` when suspending.

## Upgrade, Rollback & Uninstall (Linux)
- **Node Agent Upgrade**: Install new `/usr/local/bin/encling-node-agent`, run `sudo systemctl restart encling-agent.service`; `/var/lib/encling/agent-state.json` and `/etc/encling/agent.key` persist across upgrades.
- **Desktop Helper Upgrade**: Keep `encling-helper` stopped/restarted via `sudo systemctl restart encling-helper.service` — `table inet encling_ks` remains enforced in the kernel across service restarts and `/var/lib/encling/helper-state.json` preserves kill-switch state.
- **Rollback**: Re-install the prior binary and restart the service (`encling-agent` or `encling-helper`); no automatic binary rollback is built in.
- **Client Uninstall (Linux)**: Issue `disconnect` via IPC (clears `encling0`, policy rules, `resolvectl`, and `table inet encling_ks`), `sudo systemctl disable --now encling-helper.service`, and remove `/usr/local/bin/encling-helper`, `/etc/systemd/system/encling-helper.service`, and `/var/lib/encling/helper-state.json`.

## Troubleshooting
- **`encling-agent.service` stops when `wg-quick@wg0` restarts**: Expected (`BindsTo=wg-quick@wg0.service`); `WantedBy=wg-quick@wg0.service` automatically starts `encling-agent.service` once `wg-quick@wg0` comes back up. If `wg0` is `DOWN` (`ip link set wg0 down`), `encling-node-agent` refuses to report healthy to the API until `wg0` is brought back `UP`.
- **Kill switch blocks local LAN/SSH after disconnect**: Run `disconnect` through `encling-helper` IPC (or `sudo nft delete table inet encling_ks` in emergency recovery).

## Backup, Recovery, Node Removal & Key Rotation
| Procedure | Action |
|---|---|
| **D1 Backup & Restore Drill** | Run `./infra/d1-backup.sh` on a schedule; exports remote D1 and verifies restore into local D1. |
| **Node Recovery / Reboot** | `wg-quick@wg0` starts `encling-agent.service` (`BindsTo` + `WantedBy`); `unbound` binds `10.8.0.1` via `ip-freebind: yes`; `nftables` restores NAT/filtering; `encling-agent` purges expired peers from `/var/lib/encling/agent-state.json`. |
| **Node Removal** | Call `DELETE /v1/admin/nodes/:id` (`ENROLL_ADMIN_TOKEN`), then decommission the VM. |
| **JWT / Node Key Rotation** | Rotate JWT keys via `node infra/gen-keys.mjs`; rotate node keys on VM and call `POST /v1/admin/nodes/:id/rotate-key`. |

## Private-Beta Deployment Checklist
1. Deploy Workers + D1 migrations (`0001_init.sql` through `0004_audit.sql`) and set `JWT_PRIVATE_KEY`, `JWT_PUBLIC_KEY`, `ENROLL_ADMIN_TOKEN`, and OAuth secrets.
2. Provision Ubuntu 24.04 node(s) with `provision-node.sh` and enroll via `enroll-node.sh`.
3. Verify `infra/verify-node.sh` passes and `GET /v1/admin/nodes/:id/health` reports `healthy: true`.
4. Confirm Android/Windows live client validation gates are completed before opening beta to those platforms.
