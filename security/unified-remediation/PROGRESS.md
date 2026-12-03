# Encling — Unified Remediation Progress Tracker

**Baseline**: `main` @ `6b8a0f4ee7956e7e0e62b064b35be4cdde61ff0e`
**Branch**: `security/remediation-w3-w12-android-api-audit`
**Final verification log**: [`evidence/10-w3-w12-android-api-impl.log`](evidence/10-w3-w12-android-api-impl.log)

All statuses below are backed by commands that were actually executed on this host. Windows and Android
runtime execution is **BLOCKED** with the exact reason recorded (no Windows host; no JDK/Android SDK/device).

## Issue register

| Issue | Component | Severity | Root cause | Fix & regression test | Evidence | Status |
|---|---|---|---|---|---|---|
| `UR-01` | `infra/encling-agent.service`, `apps/node-agent` | High | `Requires=wg-quick@wg0` did not restart the agent with the tunnel; agent never checked `IFF_UP`. | `BindsTo=` + `WantedBy=… wg-quick@wg0.service`; `ensure_interface_up` + `regression_agent_refuses_health_sync_when_wg_interface_down`. | `03-ur01-systemd-restart.log`, `04-ur01-redeploy-verify.log` | **FIXED** |
| `UR-02` | `apps/desktop/helper` (Linux) | Medium | 180 s handshake freshness alone could report connected while DNS/data plane broke. | `active_dns` + TCP/53 `reachable` probe; `compute_reachable`/`reported_state`; `regression_reachable_requires_fresh_handshake_and_probe`, `regression_connect_stores_resolver_and_disconnect_clears_it`. | `08-live-ws-b-c-i.log`, `10-w3-w12-android-api-impl.log` | **FIXED** |
| `UR-03` | `apps/api` (admin/devices/audit) | Medium | Missing `GET /v1/devices`, admin suspension, audit attribution. | `GET /v1/devices`; admin provisioning/suspension; `audit_log` actor/action/target/outcome/correlation; transactional `DB.batch()`. | `08-live-ws-b-c-i.log`, `10-w3-w12-android-api-impl.log` | **FIXED** |
| `UR-04` | `Cargo.lock` x3, `.github/workflows` | Medium | Lockfile v4 rejected by `cargo 1.75.0`; CI skipped Windows helper tests, `fmt`, `clippy`, `npm audit`, infra checks. | Lockfiles at `version = 3` (verified `--locked` on VM B); `desktop.yml` helper matrix `[ubuntu-latest, windows-latest]` with `fmt`/`clippy`/`test`/`release`, Tauri job on both OSes; `api.yml` audit/typecheck/test. | `08-live-ws-b-c-i.log`, `.github/workflows/desktop.yml`, `.github/workflows/api.yml` | **FIXED (CI definition; run URLs not observable here)** |
| `UR-05` | `apps/android` (F-1…F-9) | High | Reconnect race, unchecked lease, unexpected teardown, key desync, spoofable callback, plaintext token, DNS truncation, Keystore race, orphaned devices. | Source fixes in `EnclingTunnel.kt`, `ApiClient.kt`, `AuthManager.kt`, `KeyStoreCrypto.kt`, `MainActivity.kt`, `EnclingBootReceiver.kt`; JVM tests `TunnelConfigAndHandshakeTest.kt`, `AuthRedirectTest.kt`. | `findings-android.md` §1–§5 | **FIXED (source) / JVM tests written**; compile+device **BLOCKED** |
| `UR-06` | `apps/desktop/helper` + `src-tauri` (W1–W12) | High | Missing `Win32_System_IO`; tunnel identity/config lifecycle; firewall snapshot/restore; token entropy; pipe ACL; secret ACLs; boot recovery; DNS/IPv6 leaks; watchdog; installer; IPC schema. | `windows_policy.rs` (pure policy) + `windows_os.rs` (Win32) + rewired `main.rs`; `src-tauri` request/response schema, size/deadline limits, `SECURITY_IDENTIFICATION`; UI `Connected` requires `reachable === true`. Tests: 33 helper tests on Linux + 8 Windows-only runtime tests + 4 Tauri tests. | `findings-windows.md`, `10-w3-w12-android-api-impl.log` | **FIXED (source + tests)**; Windows runtime **BLOCKED** |
| `UR-07` | `apps/android` expired-session restoration | High | Restore trusted a running backend/stale lease; a revoked session reappeared as `Connected` across process death/reboot. | `SessionLease.kt` (`SessionRestorePolicy`, `SessionRecovery`, `SessionLeaseWatchdog`), deterministic `clock`/`sleeper` injection into `EnclingTunnel`, fail-closed teardown; `SessionLeaseRestoreTest.kt` (13 tests covering the 9 required cases). | `findings-android.md` addendum | **FIXED (source + tests)**; device run **BLOCKED** |
| `UR-08` | `apps/api` audit attribution | High | Generic `'admin'` actor strings; no stable admin identity; audit/state not atomic. | `migrations/0005_admin_identity.sql` (`admins`, audit `outcome`/`correlation_id`); `lib/admin.ts` (`requireAdmin`, `resolveAdminId`, bootstrap token → stable id, min 32-char tokens); `lib/audit.ts` (sanitized actor/action/target/outcome/correlation); audit inserted in the same `DB.batch()` as each state change. | `test/audit.test.ts` (9 tests incl. two-admin attribution, rollback via trigger failure, no secret leak) | **FIXED** |
| `UR-09` | `src-tauri` + UI (W12) | Medium | Reply schema mismatch (`reachable` dropped), unknown fields/commands accepted, no size/timeout limits, server could set impersonation level. | Strict `HelperReply` (`deny_unknown_fields`, `reachable`), request/reply allow-lists, 64 KiB cap, 10 s deadline, `SECURITY_SQOS_PRESENT \| SECURITY_IDENTIFICATION`; UI only `Connected` with verified `reachable`. | `ipc_schema` (3 tests) + compile guard | **FIXED** |

## Environment

- Host: Linux (Ubuntu-family), Rust stable, Node 22, Python 3, `x86_64-pc-windows-gnu` target + `windows-sys 0.59` cached.
- No JDK 17, no Android SDK, no Gradle wrapper/emulator, no Windows host or VM, no `x86_64-w64-mingw32-windres`.
- No git push, merge, deploy, release, APK publish or production access was performed.
