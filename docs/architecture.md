# Encling Architecture

## Control Plane vs. Data Plane
- **Control Plane (`apps/api/`)**: TypeScript + Hono on Cloudflare Workers + D1 (SQLite). Handles OAuth PKCE sign-in, device registration, node listing, IP lease allocation, and monthly quota enforcement. **Never carries user VPN traffic.**
- **Data Plane (`infra/`)**: Ubuntu Linux VMs running kernel WireGuard on UDP `51820`, `nftables` NAT (`10.8.0.0/24`), and local `unbound` DNS on `10.8.0.1` (`log-queries: no`).
- **Node Agent (`apps/node-agent/`)**: Rust `systemd` service polling `POST /v1/agent/sync` every 15 seconds. No inbound admin port; fail-closed local lease expiry.
- **Clients (`apps/android/`, `apps/desktop/`)**: Generate WireGuard keys locally; only the public key is ever sent to the Control Plane.
