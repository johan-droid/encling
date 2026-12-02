# Encling

Free WireGuard-based VPN for Android (8+) and Desktop (Windows 10+, Linux).

## Repository Layout
- `apps/api/` — Control plane API (TypeScript, Hono, Cloudflare Workers + D1)
- `apps/node-agent/` — Linux WireGuard node sync daemon (Rust)
- `apps/android/` — Android client (Kotlin, Jetpack Compose, `com.wireguard.android:tunnel`)
- `apps/desktop/` — Desktop client (Tauri 2 + Rust privileged helper)
- `infra/` — Node provisioning (`cloud-init.yaml`, `nftables.conf`, `unbound.conf`)
- `docs/` — Architecture, API, security, runbook, and privacy documentation
