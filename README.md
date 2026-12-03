# Encling

Open-source, self-hosted WireGuard VPN platform with hybrid control-plane/data-plane architecture for Linux, Windows, and Android.

> **Self-Hosted Architecture**: Encling is **not** a hosted commercial VPN service. Operators deploy and run their own WireGuard Linux exit nodes and Cloudflare Workers/D1 (or compatible SQLite) control-plane API; there is no billing system or paid infrastructure requirement.

## Repository Layout
- `apps/api/` — Control-plane API (TypeScript, Hono, Cloudflare Workers + D1, Node 22+)
- `apps/node-agent/` — Linux WireGuard node sync daemon (Rust, `Cargo.lock` v3, Rust/Cargo >= 1.75)
- `apps/desktop/` — Desktop client (Tauri 2 UI + Rust privileged helper `encling-helper`, `Cargo.lock` v3, Rust/Cargo >= 1.75)
- `apps/android/` — Android client (Kotlin, Jetpack Compose, `com.wireguard.android:tunnel`, JDK 17 + Gradle 8.10.2)
- `infra/` — Ubuntu 24.04 node provisioning (`cloud-init.yaml`, `provision-node.sh`, `nftables.conf.tmpl`, `unbound.conf`, systemd units)
- `docs/` — [Architecture](docs/architecture.md), [API](docs/api.md), [Security](docs/security.md), [Runbook](docs/runbook.md), [Privacy](docs/privacy.md), [Capability Matrix](docs/capability-matrix.md)

## Quick Build & Test Commands
- **API**: `cd apps/api && npm ci && npm run typecheck && npm test`
- **Node Agent**: `cargo test --manifest-path apps/node-agent/Cargo.toml && cargo build --release --manifest-path apps/node-agent/Cargo.toml --locked`
- **Desktop Helper**: `cargo test --manifest-path apps/desktop/helper/Cargo.toml && cargo build --release --manifest-path apps/desktop/helper/Cargo.toml --locked`
- **Desktop UI**: `cargo check --manifest-path apps/desktop/src-tauri/Cargo.toml --locked` (Linux requires `libwebkit2gtk-4.1-dev`, `libappindicator3-dev`, `librsvg2-dev`, `patchelf`)
- **Android**: `cd apps/android && gradle testDebugUnitTest lintDebug` (requires JDK 17, Android SDK, and Gradle 8.10.2)
- **Infra Checks**: `./infra/test-infra-templates.sh`

## Current Platform Verification Status
- **Linux (Node + Helper + API Reconciliation)**: Validated live across Ubuntu 24.04 KVM VMs (tunnel, DNS/IPv6 leak prevention, strict kill switch, crash/reboot recovery, API reconciliation).
- **Android & Windows**: Source-audited and updated with unit tests; **live physical-device / Windows-host runtime verification has not yet been executed** (see `security/unified-remediation/BETA-READINESS.md`).
- **Release decision**: **NO-GO** for a private beta on current evidence — see [`security/final-acceptance/ACCEPTANCE-REPORT.md`](security/final-acceptance/ACCEPTANCE-REPORT.md), [`TEST-MATRIX.md`](security/final-acceptance/TEST-MATRIX.md) and [`docs/capability-matrix.md`](docs/capability-matrix.md) for what is verified versus blocked.
