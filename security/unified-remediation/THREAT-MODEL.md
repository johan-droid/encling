# Threat Model — Encling cross-platform client & backend

**Scope**: Linux node agent, Linux/macOS helper, Windows helper + Tauri desktop app, Android app,
control-plane API. **Baseline**: `6b8a0f4ee7956e7e0e62b064b35be4cdde61ff0e`.

## 1. Assets

| Asset | Where it lives | Protection |
|---|---|---|
| WireGuard private key | `encling0.conf` (`C:\ProgramData\Encling` on Windows), Keychain/Keystore on macOS/Android | Owner-only protected DACL / OS keystore; never logged; never in error strings |
| Helper IPC bearer token | `token` file next to the config | CSPRNG (32 bytes), owner-only ACL, SID-checked named pipe |
| Admin credentials / sessions | API `admins` table, hashed | Hashed at rest, `ENROLL_ADMIN_TOKEN`-gated bootstrap, no defaults |
| Device identity / session lease | API, Android local store | Encrypted store; lease expiry enforced fail-closed |
| Firewall policy state | Windows OS profiles | Snapshot + journal, verified restore, fail closed |

## 2. Adversaries

1. **Same-host unprivileged user / malicious process** — tries to read the private key, impersonate the UI to the helper, or drive the helper.
2. **Network attacker / hostile Wi-Fi** — DNS manipulation, IPv6 leak, captive-portal injection.
3. **Malicious or compromised API client** — privilege escalation to admin actions, forged audit trails.
4. **Local API operator / insider** — attempts attribution laundering (acting under another admin's name).
5. **Physical device attacker** — offline access to the Android app store, reboot-persistence abuse.
6. **Supply chain** — dependency or CI compromise.

## 3. Mitigations implemented in this campaign

- **IPC (Windows)** — pipe DACL restricted to SYSTEM/Administrators/installing owner, `PIPE_REJECT_REMOTE_CLIENTS`, client SID check on every accepted connection, strict request/reply JSON allow-lists (`deny_unknown_fields`, allow-listed commands/states), 64 KiB frame cap, 10 s read/write deadlines, `SECURITY_SQOS_PRESENT | SECURITY_IDENTIFICATION` on the client handle. A hostile local process cannot read the token, connect from another user, or stall the UI.
- **Secrets on disk (Windows)** — explicit protected owner-only DACL on key/token/state, atomic replace, post-write SDDL verification, overwrite-then-unlink on removal. Errors and logs are sanitized of key material.
- **Firewall integrity** — full profile snapshot, journaled transaction, verified restore of only Encling-owned values, rollback on any failure, fail closed if the journal is corrupt or drifted. No downgrade path to `blockinbound,allowoutbound`.
- **Tunnel identity and recovery** — one stable identity across install/status/uninstall; durable config written before the service is registered; boot task re-arms fail-closed policy; service-side watchdog detects a dead interface or stale handshake and reports `connecting` instead of a false `connected`.
- **Leak prevention** — IPv6 is declared unsupported and explicitly blocked on egress while the tunnel carries IPv4; DNS is set per address family and torn down exactly.
- **Truthful UI state** — `Connected` requires `state === "connected"`, a fresh handshake, and a verified `reachable` probe; the helper's `reported_state` enforces the same rule server-side of the pipe.
- **Android restore** — an expired, malformed, or missing lease can never restore `Connected`; a backend without a valid lease is torn down; the watchdog expires a live lease into a safe disconnect; a failed teardown reports recovery-required, not `Disconnected`.
- **Admin attribution** — escalation is possible only with an authenticated admin row; audit rows carry a stable admin id, sanitized actor, action, target, outcome and correlation id, and are written in the same atomic batch as the state change, so a successful mutation cannot silently lack its audit.
- **CI gates** — Windows helper tests and Tauri tests run on `windows-latest`; Android unit tests and lint run on Temurin 17 + Gradle 8.10.2; API runs `npm audit --omit=dev`, typecheck and tests.

## 4. Out-of-scope / accepted risks

| Risk | Rationale |
|---|---|
| Helper running as a service is a high-value local target | Mitigated by ACLs, SID check, token, minimal command surface; full privilege separation would need a second low-privilege broker process (future work). |
| `netsh`-based policy application can be subverted by an admin-level attacker | An attacker with admin rights already controls the firewall; Encling only claims integrity against unprivileged users and crash/partial-failure states. |
| In-process watchdog cannot survive helper termination | Boot recovery task covers the reboot path; instant re-arm would need a separate watchdog service. |
| IPv6 tunnel data plane unsupported | Declared explicitly, egress blocked; dual-stack is a relay/protocol change. |
| Keystore master key not bound to user authentication | Background restore after reboot is a product requirement; credential-change invalidation is not claimed. |
| No hardware attestation of the desktop client | Out of scope for beta; server-side device records are the current trust anchor. |
