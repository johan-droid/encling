# Test Matrix

Branch `release/rc-final-acceptance` · base `main` @ `6b8a0f4ee7956e7e0e62b064b35be4cdde61ff0e`.
Every PASS below comes from an executed command; the raw output is in
`evidence/local-acceptance.log` (reproduce with `./security/final-acceptance/run-local-acceptance.sh`).

## A. Executed on this host

| ID | Suite | Command | Exit | Result | Evidence |
|---|---|---|---|---|---|
| T1 | Helper formatting | `cargo fmt -- --check` (apps/desktop/helper) | 0 | PASS | local-acceptance.log `EXIT(helper-fmt)=0` |
| T2 | Helper lint (Linux) | `cargo clippy --offline --all-targets -- -D warnings` | 0 | PASS, 0 warnings | `EXIT(helper-clippy)=0` |
| T3 | Helper lint (Windows target) | `cargo clippy --offline --target x86_64-pc-windows-gnu --all-targets -- -D warnings` | 0 | PASS, 0 warnings | `EXIT(helper-clippy-windows)=0` |
| T4 | Helper unit/policy tests | `cargo test --offline --locked` | 0 | **33 passed, 0 failed** | `running 33 tests`, `test result: ok` |
| T5 | Helper Windows-target compile | `cargo check --offline --target x86_64-pc-windows-gnu --all-targets` | 0 | PASS | `EXIT(helper-check-windows)=0` |
| T6 | Helper release build | `cargo build --offline --release --locked` | 0 | PASS | `EXIT(helper-build)=0` |
| T7 | Tauri formatting | `cargo fmt -- --check` (apps/desktop/src-tauri) | 0 | PASS | `EXIT(tauri-fmt)=0` |
| T8 | Tauri lint | `cargo clippy --offline --all-targets -- -D warnings` | 0 | PASS | `EXIT(tauri-clippy)=0` |
| T9 | Tauri tests (IPC schema + compile guard) | `cargo test --offline --locked` | 0 | **4 passed, 0 failed** | `EXIT(tauri-test)=0` |
| T10 | Tauri check | `cargo check --offline --locked` | 0 | PASS | `EXIT(tauri-check)=0` |
| T11 | Node agent formatting | `cargo fmt -- --check` | 0 | PASS | `EXIT(agent-fmt)=0` |
| T12 | Node agent lint | `cargo clippy --offline --all-targets -- -D warnings` | 0 | PASS | `EXIT(agent-clippy)=0` |
| T13 | Node agent tests | `cargo test --offline --locked` | 0 | **7 passed, 0 failed** | `EXIT(agent-test)=0` |
| T14 | Node agent release build | `cargo build --offline --release --locked` | 0 | PASS | `EXIT(agent-build)=0` |
| T15 | API typecheck | `npm run typecheck` | 0 | PASS | `EXIT(api-typecheck)=0` |
| T16 | API tests | `npm test` | 0 | **24 passed / 5 files, 0 failed** | `EXIT(api-test)=0`, `Tests 24 passed (24)` |
| T17 | API dependency audit | `npm audit --omit=dev --audit-level=high` | 0 | 0 vulnerabilities | `EXIT(api-audit)=0` |
| T18 | Infra templates + systemd units | `./infra/test-infra-templates.sh` | 0 | PASS | `EXIT(infra-templates)=0` |
| T19 | Tracked secret scan | `git grep -IlE` for private-key banners / API tokens | 0 | `NO_PRIVATE_KEYS_OR_TOKENS_FOUND`, `NO_API_TOKENS_FOUND` | log section `tracked-secret-scan` |
| T20 | Placeholder scan | `git grep -nE "TODO\|FIXME\|XXX\|unimplemented!\|todo!" -- apps/*/src apps/*/app/src` | 1 (no matches) | PASS — no placeholders in app source | `evidence/todo-scan.log` |
| T21 | Whitespace/conflict check | `git diff --check` | 0 | PASS | `EXIT(diff-check)=0` |
| T22 | Workflow syntax | PyYAML parse of all `.github/workflows/*.yml` | 0 | PASS (5 files, jobs enumerated) | §CI-RESULTS |
| T23 | API test DB migrations | `startup()` applies `0001`–`0005` in the test harness | 0 | PASS (24 tests use migrated schema) | `apps/api/test/harness.ts` |

## B. Unit/integration test inventory

| Suite | Count | Coverage |
|---|---|---|
| `apps/desktop/helper` (33) | 21 policy + 8 Windows-only + 4 shared/Linux | W1–W12 planning, firewall journal, tokens, ACLs, pipe DACL, DNS/routes, watchdog, installer, IPC, Linux reachability |
| `apps/desktop/src-tauri` (4) | 3 IPC schema + 1 compile guard | request/reply allow-lists, connect schema, `reachable` passthrough, `Win32_System_IO` |
| `apps/node-agent` (7) | agent | interface check, sync body hashing, revocation/health behaviour |
| `apps/api` (24, 5 files) | `remediation` 6, `audit` 9, `infra` 3, `security` 3, `core` 3 | duplicate usage, stale sequence, concurrent IPAM, suspension, revocation, admin attribution, transaction rollback, token integrity, PKCE, redirect allow-list |
| Android JVM tests (written, not executed) | 13 lease + 8 config/handshake + 3 redirect | expired/missing/malformed lease, watchdog, teardown failure, DNS/IPv6 config, redirect spoofing |

## C. Not executed (BLOCKED)

| ID | Test | Status | Exact blocker / needed action |
|---|---|---|---|
| B1 | Windows helper runtime tests (`#[cfg(all(test, windows))]`: real ACLs, real named pipe, fake-`netsh` firewall transaction) | BLOCKED | No Windows host/VM on this machine. Run `desktop.yml` `helper-test` on `windows-latest`, or a Windows 10/11 VM with WireGuard for Windows + admin. |
| B2 | Windows cross-link of the test binary (`cargo test --target x86_64-pc-windows-gnu --no-run`) | BLOCKED | `x86_64-w64-mingw32-gcc` not installed. Install `gcc-mingw-w64-x86-64`; compile coverage already exists via T3/T5. |
| B3 | Tauri Windows build (`tauri-winres`) | BLOCKED | Missing `x86_64-w64-mingw32-windres`; needs `mingw-w64` or a native Windows runner. |
| B4 | Android `gradle testDebugUnitTest lintDebug` + `assembleRelease` | BLOCKED | No JDK 17, Android SDK, Gradle wrapper or device. Authoritative: `android.yml` (Temurin 17, Gradle 8.10.2). |
| B5 | Android device/emulator lifecycle (VpnService, reboot, kill switch, DNS, IPv6) | BLOCKED | Requires physical device or emulator with `adb`. |
| B6 | Linux QEMU two-VM end-to-end (tunnel, DNS, kill switch, packet capture, reboot) | BLOCKED | Lab VM images not present on this host; earlier campaign evidence preserved in `security/phase-4.*` and `security/unified-remediation/evidence/`. |
| B7 | GitHub Actions execution and run URLs | BLOCKED | No GitHub API/network access from this host. |

## D. Finding → test → runtime evidence

| Finding | Implementation | Regression test | Runtime evidence |
|---|---|---|---|
| UR-01 agent restart ordering | `infra/encling-agent.service`, `provision-node.sh` | `regression_agent_refuses_health_sync_when_wg_interface_down` | BLOCKED (no lab VM) |
| UR-02 helper reachability | `compute_reachable`/`reported_state` | `regression_reachable_requires_fresh_handshake_and_probe` | PASS (T4) |
| UR-03 device listing/suspension/audit | API routes | `remediation.test.ts`, `audit.test.ts`, `infra.test.ts` | PASS (T16) |
| UR-04 lockfile/CI | `Cargo.lock` v3, workflows | T6/T14 `--locked`, workflow parse T22 | BLOCKED (no CI run) |
| UR-05 Android F-1…F-9 | `EnclingTunnel.kt` etc. | JVM tests written | BLOCKED (B4/B5) |
| UR-06 W3–W12 | `windows_policy.rs` + `windows_os.rs` | 21 policy tests (T4) + 8 Windows runtime tests | Policy PASS, Windows runtime BLOCKED (B1) |
| UR-07 Android expired lease | `SessionLease.kt` | 13 `SessionLeaseRestoreTest` cases | BLOCKED (B4/B5) |
| UR-08 API attribution | `admins`, `lib/audit.ts` | `audit.test.ts` (9) | PASS (T16) |
| UR-09 IPC/UI hardening | `src-tauri`, `app.js` | `ipc_schema` (3) | PASS (T9), Windows pipe runtime BLOCKED |
| F-10 lease restore | `SessionLease.kt` | 13 JVM tests | BLOCKED (B4/B5) |
