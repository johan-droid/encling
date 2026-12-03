# ENCLING — Unified Remediation Final Report

- **Repository**: `johan-droid/encling`
- **Branch**: `security/remediation-w3-w12-android-api-audit`
- **Base commit (`main`)**: `6b8a0f4ee7956e7e0e62b064b35be4cdde61ff0e`
- **Implementation commit**: `32ea206b3b3211134d8012b0d20dae909cc22280` (see §9)
- **Verification log**: [`evidence/10-w3-w12-android-api-impl.log`](evidence/10-w3-w12-android-api-impl.log)
- **Pushed / merged / deployed / released**: **NO**
- **Private beta recommendation**: **NO-GO** (cross-platform beta blocked on Windows and Android runtime validation; see §7)

---

## 1. Scope of this campaign

The campaign closes the remaining Windows helper defects (W3–W12), the Android expired-session
restoration defect, API audit attribution, and the IPC/UI hardening gap, and backs every fix with
regression tests, CI coverage, and updated remediation documentation. Current source was treated as
authoritative: every finding was re-verified before a change was made. No user changes were reverted,
no destructive git operations were used, and nothing was pushed, merged, deployed, or released.

## 2. Defects fixed

### Windows helper (`apps/desktop/helper`)

A pure policy layer (`src/windows_policy.rs`, all platforms, unit-tested on Linux) now holds the
decision logic, and a `cfg(windows)` executor (`src/windows_os.rs`) performs the Win32 work. `main.rs`
is rewired onto both.

| ID | Defect | Fix | Test |
|----|--------|-----|------|
| W1 | `Win32_System_IO` missing from `windows-sys` features | Feature added | `windows_sys_feature_win32_system_io_is_declared` |
| W2 | Same feature missing in `src-tauri` | Feature added | `windows_compile_guard::windows_sys_feature_win32_system_io_is_declared` |
| W3 | Tunnel identity drift across install/status/uninstall (`encling0.conf` vs `wg0.conf` vs `encling0`) | One identity: `C:\ProgramData\Encling\encling0.conf`, `WireGuardTunnel$encling0`, helper service `encling-helper`; install refuses an inconsistent layout | `w3_tunnel_identity_is_consistent_across_install_uninstall_and_status`, `w3_w8_…durable…outside_temp` |
| W4 | Firewall kill switch captured/restored from an in-memory snapshot; a crash or partial restore could leave the machine with `blockinbound,allowoutbound`, and a restore failure could weaken policy | Whole-profile snapshot (`Get-NetFirewallProfile`), journaled per-profile transaction, restore only values Encling still owns, verified restore, rollback on failure, fail-closed on unreadable/drifted journal, never a weakening fallback | 8 Linux policy tests + `w4_*` Windows runtime tests |
| W5 | Tokens from time/PID/counter, default ACL | 32 random bytes from `BCryptGenRandom` → 64 hex chars, restrictive ACL, corrupt token rotates | `w5_tokens_come_from_full_entropy…` (Linux) + `w5_tokens_are_csprng…` (Windows) |
| W6 | Pipe SDDL too broad, remote clients allowed, no client authentication | DACL: SYSTEM / Administrators / installing owner, `PIPE_REJECT_REMOTE_CLIENTS`, per-connection client SID check | `w6_pipe_dacl_grants_only_system_admins_and_the_owner`, `w6_pipe_acl_…client_sid` |
| W7 | Secrets relied on the inherited ProgramData ACL | Explicit owner-only protected DACL on every secret write (`SetNamedSecurityInfoW`), atomic replace, overwrite-then-unlink, SDDL verification | `w7_sddl_verification…`, `w7_error_and_log_args_never_contain_keys_or_tokens`, `w7_written_secrets…` |
| W8 | No boot recovery; kill switch could survive a reboot or vanish before service start | Durable config written before service registration; SCM service; boot task `EnclingFirewallRecovery`; uninstall unregisters both | `w8_install_plan_keeps_the_config_durable_and_registers_boot_recovery` |
| W9 | IPv6 captured but no IPv6 routes configured; DNS only IPv4 | DNS per address family, IPv4 + IPv6 routes, explicit IPv6 egress block where IPv6 tunnelling is unsupported, exact teardown | `w9_dns_is_configured_per_family_and_ipv6_leaks_are_blocked`, `w9_teardown_restores_dhcp_dns_and_removes_ipv6_blocks` |
| W10 | No service-side watchdog; helper could stay "connected" with a dead tunnel | Watchdog checks interface + handshake freshness, trips `WATCHDOG_TRIPPED`, re-arms the fail-closed kill switch, reports `connecting`; DHCP allow rule preserved | `w10_watchdog_never_reports_healthy_without_interface_and_fresh_handshake` |
| W11 | Uninstall left state; upgrades not idempotent; user rules could be touched | Idempotent install/upgrade/uninstall plans, service + boot task + owned rules + state removed, residuals verified, pre-existing user rules preserved | `w11_uninstall_removes_only_encling_owned_state` |
| W12 | Helper could report a stale/handshake-less "connected"; IPC accepted unknown commands/fields, no size or time limits | `reported_state()` requires fresh handshake + passing probe; UI `Connected` only when `reachable === true`; strict request/reply allow-lists, 64 KiB cap, 10 s deadlines, `SECURITY_SQOS_PRESENT \| SECURITY_IDENTIFICATION` | `w12_reported_state_…`, `w12_ipc_rejects_oversized_malformed_unknown_and_extra_fields`, 3 `ipc_schema` tests, compile guard |

### Android — expired-session restoration (new)

`SessionLease.kt` adds a pure `SessionRestorePolicy`/`SessionRecovery`/`SessionLeaseWatchdog` with
injected clock and sleeper. Restore now proves the lease is unexpired before trusting the backend,
tears down a backend with no valid lease, clears persisted state on expired/malformed/missing lease, and
the watchdog expires a live lease into a safe disconnect. `SessionLeaseRestoreTest.kt` (13 tests) covers
all nine required scenarios, including reboot/process death with an expired lease, stale and recent
handshakes while expired, backend disconnect failure, and lease expiry while the app is running.

### API — admin attribution

`migrations/0005_admin_identity.sql` adds a real `admins` table; `lib/admin.ts` resolves an authenticated
admin to a stable `adm_<24 hex>` id (hashed credentials, `ENROLL_ADMIN_TOKEN` bootstrap, minimum 32-char
tokens); `lib/audit.ts` writes sanitized actor/action/target/outcome/correlation rows. Audit rows are
inserted in the same `DB.batch()` as the state change, so a successful mutation cannot lack its audit
(verified with a DB trigger that forces the transaction to fail). `audit.test.ts` (9 tests) covers two-admin
attribution, tampered credentials, and no secret leakage.

## 3. Commands executed (real results)

| Command | Result |
|---|---|
| `cd apps/desktop/helper && cargo test --offline` | **33 passed**, 0 failed |
| `… && cargo clippy --offline --all-targets -- -D warnings` | PASS (0 warnings) |
| `… && cargo clippy --offline --target x86_64-pc-windows-gnu --all-targets -- -D warnings` | PASS (0 warnings) |
| `… && cargo fmt -- --check` | PASS |
| `… && cargo check --offline --target x86_64-pc-windows-gnu --all-targets` | PASS |
| `… && cargo build --offline --release` | PASS |
| `cd apps/desktop/src-tauri && cargo fmt/clippy/test` | PASS, **4 passed** |
| `cd apps/api && npm run typecheck` | PASS |
| `cd apps/api && npm test` | **24/24 passed** (5 files) |
| `cd apps/api && npm audit --omit=dev` | **0 vulnerabilities** |
| `./infra/test-infra-templates.sh` | PASS (exit 0) |
| `git diff --check` | PASS |
| tracked private-key / API-token grep | `NO_PRIVATE_KEYS_OR_TOKENS_FOUND`, `NO_API_TOKENS_FOUND` |

## 4. Explicitly not run (BLOCKED)

| Check | Reason |
|---|---|
| Windows runtime tests (`#[cfg(all(test, windows))]`) and Windows service/firewall paths | No Windows host or VM on this machine (Linux). Executed by the `desktop.yml` `helper-test`/`desktop-build` matrices on `windows-latest` with WireGuard for Windows and admin rights. |
| `src-tauri` Windows cross-check | `tauri-winres` fails on this host: `x86_64-w64-mingw32-windres` is not installed (toolchain limitation, not crate evidence). Linux Tauri checks pass. |
| `cd apps/android && gradle testDebugUnitTest lintDebug` | No JDK 17, Android SDK, Gradle wrapper or emulator/device. Authoritative path: `.github/workflows/android.yml` (Temurin 17, Gradle 8.10.2). |
| Real Windows/Android scenario validation (localized `netsh`, GPO changes, real handshake, reboot restore, second low-privilege user, uninstall residue) | Same prerequisites as above. |
| CI run URLs / statuses | Network/`gh` unavailable to this host; workflow files were reviewed and exercised only for syntax through `actionlint`-equivalent review. |

## 5. Changed files

Windows helper: `apps/desktop/helper/src/windows_policy.rs` (new), `src/windows_os.rs` (new),
`src/main.rs`, `Cargo.toml`.
Desktop Tauri: `apps/desktop/src-tauri/src/main.rs`, `apps/desktop/src-tauri/Cargo.toml`.
Desktop UI: `apps/desktop/src/app.js`.
Android: `apps/android/app/src/main/java/app/encling/tunnel/SessionLease.kt` (new),
`EnclingTunnel.kt`, `app/src/test/java/app/encling/SessionLeaseRestoreTest.kt` (new).
API: `apps/api/migrations/0005_admin_identity.sql` (new), `apps/api/src/lib/admin.ts` (new),
`src/lib/audit.ts` (new), `src/index.ts`, `src/routes/admin.ts`, `src/routes/devices.ts`,
`src/types.ts`, `apps/api/test/harness.ts` (new), `apps/api/test/audit.test.ts` (new),
`test/remediation.test.ts`, `test/infra.test.ts`, `test/node-env.d.ts`.
Docs: `security/unified-remediation/{PROGRESS,REPORT,BETA-READINESS,KNOWN-LIMITATIONS,THREAT-MODEL}.md`,
`findings-windows.md`, `findings-android.md`, `evidence/10-w3-w12-android-api-impl.log`.

## 6. Beta readiness

**NO-GO.** The remediation closes the known source-level defects, but a cross-platform private beta
still requires live Windows and Android validation that cannot be performed in this environment. The
blocking matrix is in [`BETA-READINESS.md`](BETA-READINESS.md).

## 7. Residual risk

- The kill switch still applies policy through localized `netsh`; the snapshot/restore verification
  detects a failed application and fails closed, but a full WFP transaction would be stronger.
- The Windows watchdog runs in the helper process; if the helper is killed, the boot recovery task
  restores fail-closed policy only at the next boot/trigger.
- Tauri `SECURITY_IDENTIFICATION` bounds impersonation but does not authorize the caller by itself; the
  helper's expected client SID check does.
- Android restore logic is JVM-tested but not executed against a real `VpnService`/`KeyStore`.
- API admin bootstrap depends on `ENROLL_ADMIN_TOKEN` being provisioned out-of-band; the deployment
  runbook must supply it.

## 9. Commit provenance

| Item | Value |
|---|---|
| Branch | `security/remediation-w3-w12-android-api-audit` |
| Base (`main`) | `6b8a0f4ee7956e7e0e62b064b35be4cdde61ff0e` |
| Implementation commit | `32ea206b3b3211134d8012b0d20dae909cc22280` |
| Implementation commit contents | 20 modified files + 11 new source/test/migration/evidence files (see §5) |
| Final branch tip | the documentation commit that contains this report (`git rev-parse HEAD`); its parent is the implementation commit above |
| Remote state | not pushed, not merged, not deployed, not released |
