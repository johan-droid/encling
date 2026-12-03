# Workstream G — Windows Client Audit & Remediation (`apps/desktop`)

**Baseline**: `main` @ `6b8a0f4ee7956e7e0e62b064b35be4cdde61ff0e`
**Branch**: `security/remediation-w3-w12-android-api-audit`
**Scope**: `apps/desktop/helper/**`, `apps/desktop/src-tauri/**`, `apps/desktop/src/app.js`, `.github/workflows/desktop.yml`
**Evidence**: [`evidence/10-w3-w12-android-api-impl.log`](evidence/10-w3-w12-android-api-impl.log)

Every finding below was re-verified against the current source before it was changed. All twelve now have production code plus a regression test. **No Windows runtime execution was possible on this Linux host**, so runtime validation is BLOCKED and must run on the `windows-latest` CI job (`helper-test` and `desktop-build` matrices) — see §3.

---

## 1. Status

| ID | Severity | Fix | Regression test |
|----|----------|-----|-----------------|
| W1 | High | `Win32_System_IO` added to `helper/Cargo.toml` | `windows_sys_feature_win32_system_io_is_declared` (helper) |
| W2 | High | `Win32_System_IO` added to `src-tauri/Cargo.toml` | `windows_compile_guard::windows_sys_feature_win32_system_io_is_declared` |
| W3 | High | One stable identity: `encling0.conf` in `C:\ProgramData\Encling`, `WireGuardTunnel$encling0`, all `netsh`/`wg`/uninstall commands use it; `install` refuses an inconsistent layout | `w3_tunnel_identity_is_consistent_across_install_uninstall_and_status`, `w3_w8_tunnel_config_is_durable_hardened_and_outside_temp` |
| W4 | High | Complete snapshot → journaled transaction → apply → verified restore; rollback on failure; fail closed on unreadable/drifted state; no weakening fallback; pre-clean deletions idempotent | `w4_arm_and_disarm_restore_exact_policy_and_keep_foreign_rules`, `w4_partial_rule_failure_rolls_back_profiles_and_drops_journal`, `w4_disarm_fails_closed_when_restore_cannot_be_verified`, `w4_corrupt_journal_fails_closed_without_touching_policy` (Windows runtime) + 8 policy tests on Linux |
| W5 | High | `BCryptGenRandom`-only tokens; no time/PID/counter fallback; 64 hex chars; restrictive ACL; corrupt token rotated | `w5_tokens_are_csprng_unique_persisted_and_corruption_rotates` (Windows runtime), `w5_tokens_come_from_full_entropy_and_never_from_clock_or_pid` |
| W6 | Medium-High | Pipe SDDL grants SYSTEM/Administrators/installing owner only; `PIPE_REJECT_REMOTE_CLIENTS`; per-connection client SID check | `w6_pipe_acl_is_restrictive_and_reports_the_connected_client_sid` (Windows runtime), `w6_pipe_dacl_grants_only_system_admins_and_the_owner` |
| W7 | High | Private key/token/state/config written with explicit owner-only protected DACL (`SetNamedSecurityInfoW`), atomic replace, SDDL verification, overwrite-then-unlink | `w7_written_secrets_carry_an_owner_only_protected_dacl` (Windows runtime), `w7_sddl_verification_accepts_only_protected_owner_only_dacls`, `w7_error_and_log_args_never_contain_keys_or_tokens` |
| W8 | High | Durable config before service install; helper runs as an SCM service; boot scheduled task `EnclingFirewallRecovery` (`--recover-firewall`); uninstall unregisters both | `w8_install_plan_keeps_the_config_durable_and_registers_boot_recovery` |
| W9 | Medium | DNS per address family, IPv4/IPv6 routes, explicit IPv6 egress block when IPv6 tunnelling is unsupported (documented), exact teardown of routes/DNS | `w9_dns_is_configured_per_family_and_ipv6_leaks_are_blocked`, `w9_teardown_restores_dhcp_dns_and_removes_ipv6_blocks` (Windows runtime `w9` path) |
| W10 | Medium | Service-side watchdog checks interface + handshake freshness, trips `WATCHDOG_TRIPPED`, re-arms the fail-closed kill switch and reports `connecting`; DHCP allow rule keeps leases alive | `w10_watchdog_never_reports_healthy_without_interface_and_fresh_handshake`, `regression_reachable_requires_fresh_handshake_and_probe` |
| W11 | Medium | Idempotent install/upgrade/uninstall plans; service + scheduled task + rules + state removed; residuals verified; pre-existing user rules untouched | `w11_uninstall_removes_only_encling_owned_state`, `w3_tunnel_identity_is_consistent_across_install_uninstall_and_status` |
| W12 | Low | Helper state derived from verified tunnel/probe state; UI shows `Connected` only with `reachable === true`; request/response schema allow-lists, unknown commands/fields/states rejected, 64 KiB frame cap, 10 s deadline, `SECURITY_SQOS_PRESENT \| SECURITY_IDENTIFICATION` | `w12_reported_state_requires_fresh_handshake_and_healthy_probe`, `w12_ipc_rejects_oversized_malformed_unknown_and_extra_fields` + 3 `ipc_schema` tests + 1 compile guard |

Status: **FIXED (source + tests)**. Windows runtime execution of the Windows-only tests: **BLOCKED on this host** — they are compiled on every platform (Windows-target clippy clean) and are executed by the `helper-test` matrix on `windows-latest`.

---

## 2. What changed

### Helper (`apps/desktop/helper`)

- `src/windows_policy.rs` (new): pure, cross-platform policy layer — identity/paths, complete firewall snapshot parsing, transactional install/restore/rollback planning, recovery journal codec, token policy, file/pipe SDDL, ACL verification, DNS/route plan, watchdog decision logic, installer plan, IPC validation. 26+ Linux-runnable unit tests (`cargo test` → 33 passed).
- `src/windows_os.rs` (new, `cfg(windows)`): Win32 execution layer — `BCryptGenRandom`, `SetNamedSecurityInfoW`/`GetNamedSecurityInfoW`, atomic `MoveFileExW` writes, pipe SDDL + client SID + `PeekNamedPipe` deadline reads, firewall apply/restore via `netsh`/PowerShell with journal, tunnel/helper service + boot task install/uninstall, SCM dispatcher. Contains `#[cfg(all(test, windows))] mod tests`: real on-disk ACL write + SDDL inspection, token CSPRNG/persistence/corruption rotation, real named-pipe connect + client SID + framing, and a stateful fake `netsh` for arm → rollback → verified restore → journal removal, and corrupt-journal fail-closed.
- `src/main.rs`: rewired to the new modules; Windows service entry (`--service`) with console fallback, boot recovery (`--recover-firewall`), install/uninstall entry points, watchdog thread + `WATCHDOG_TRIPPED`, truthful disconnect failure, sanitized errors.
- `Cargo.toml`: `windows-sys` features for crypto, services, threading, and the new `Win32_System_Pipes`.

### Tauri (`apps/desktop/src-tauri`)

- `HelperReply` now includes `reachable` (previously silently dropped by serde) and enforces `deny_unknown_fields` — an unknown field from the helper is rejected instead of ignored.
- New `encode_helper_request`: allow-lists `connect|disconnect|status|set_killswitch`, requires the complete connect config schema, requires a boolean `set_killswitch.on`, injects the token (never trusts a caller-supplied one), caps frames at 64 KiB.
- New `validate_helper_reply`: size cap, strict schema, allow-listed states, bounded error strings.
- Windows pipe client: `SECURITY_SQOS_PRESENT | SECURITY_IDENTIFICATION` on `CreateFileW`; deadline-bounded `PeekNamedPipe`/`ReadFile` reads (stalled helper can no longer hang the UI).
- Unix pipe client: `set_read_timeout`/`set_write_timeout` and reply-length cap.
- Tests: `windows_compile_guard` (W2) + `ipc_schema` (3 tests).

### UI (`apps/desktop/src/app.js`)

- `Connected` requires `reply.state === "connected"`, a fresh `lastHandshake`, **and** `reply.reachable === true`. Unverified or unreachable tunnels degrade to `Connecting` instead of a false `Connected`.

### CI

`.github/workflows/desktop.yml` already runs the helper matrix on `[ubuntu-latest, windows-latest]` with `fmt`, `clippy -D warnings`, `test`, `build --release --locked`, and the Tauri crate on both OSes with `fmt`, `clippy`, `test`, `check`. The new Windows-only tests therefore execute on a real `windows-latest` runner.

---

## 3. Verification performed (and what did not run)

| Command | Result |
|---|---|
| `helper: cargo fmt -- --check` | PASS |
| `helper: cargo clippy --offline --all-targets -- -D warnings` | PASS (0 warnings) |
| `helper: cargo clippy --offline --target x86_64-pc-windows-gnu --all-targets -- -D warnings` | PASS (0 warnings, including the new Windows-only tests) |
| `helper: cargo test --offline` | PASS `33 passed; 0 failed` |
| `helper: cargo check --offline --target x86_64-pc-windows-gnu --all-targets` | PASS |
| `helper: cargo build --offline --release` | PASS |
| `src-tauri: cargo fmt / clippy / test` | PASS, `4 passed` |
| `api: typecheck / 24 tests / npm audit` | PASS, 0 vulnerabilities |
| `./infra/test-infra-templates.sh` | PASS |
| `git diff --check` | PASS |
| `git grep` private-key / API-token scan (tracked files) | `NO_PRIVATE_KEYS_OR_TOKENS_FOUND`, `NO_API_TOKENS_FOUND` |

**BLOCKED**
1. **Windows runtime execution** of `#[cfg(all(test, windows))]` tests and the Windows service/firewall paths: this host is Linux. Required: `windows-latest` (`desktop.yml` `helper-test` matrix) or a Windows 10/11 VM with WireGuard for Windows and administrator rights. Cross-compiling `src-tauri` on this host additionally fails in `tauri-winres` because `x86_64-w64-mingw32-windres` is not installed; that is a toolchain limitation, not crate evidence.
2. **Manual Windows scenario validation** (real `netsh` localized output, GPO policy changes, reboot recovery, uninstall residue, second low-privilege user on the pipe) — same prerequisite.

---

## 4. Residual risk

- `netsh` parsing is replaced by locale-independent PowerShell `Get-NetFirewallProfile`, but the kill switch still uses `netsh` to set policy; a localized failure is detected (snapshot/restore verification) and fails closed rather than loosening.
- The watchdog runs inside the helper process: if the helper itself is killed, the boot-time recovery task re-arms fail-closed policy, but only after the next boot/trigger. A kernel-level WFP callout remains future work.
- Tauri `SECURITY_IDENTIFICATION` bounds impersonation but does not by itself authorize the caller; the helper's SID check plus token compare do.
