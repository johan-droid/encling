# Final Acceptance Report

- **Project**: Encling — self-hosted WireGuard VPN platform (Android, Windows, Linux, API, node agent)
- **Branch**: `release/rc-final-acceptance`
- **Base**: `main` @ `6b8a0f4ee7956e7e0e62b064b35be4cdde61ff0e`
- **Prior remediation**: `32ea206b3b3211134d8012b0d20dae909cc22280` (implementation), `96ad95264a6eea4a86aad5da11791039a01efbe8` (docs) on `security/remediation-w3-w12-android-api-audit`
- **Pushed / merged / deployed / released**: **NO**
- **Final decision**: **NO-GO** for a private beta release candidate on this host's evidence.

## 1. Why NO-GO

The remediation is implemented and locally verifiable, but three security-critical gates cannot be
executed in this environment and are required by the acceptance contract:

1. **Windows runtime** — the privileged helper's firewall snapshot/restore, service lifecycle, boot
   recovery, named-pipe ACL/SID enforcement, and secret ACLs have never been executed on Windows here.
   Compilation for `x86_64-pc-windows-gnu` and 21 policy tests are not Windows acceptance.
2. **Android runtime** — `VpnService` lifecycle, real tunnel health, reboot restore, Keystore behaviour,
   DNS/IPv6 handling and the kill-switch-adjacent always-on behaviour are unexecuted (no JDK/SDK/device).
3. **Live Linux end-to-end** — the QEMU two-VM lab images are absent, so live tunnel/DNS/kill-switch/
   leak tests from the earlier campaign could not be re-run; only unit/integration suites were re-executed.

Additionally no CI run was observable: workflows were hardened and syntax-checked, but no job result
exists to cite. Workflow files are not proof of execution.

## 2. What was executed and passed

| Area | Result |
|---|---|
| Helper (Rust) | fmt, clippy Linux + Windows target, 33 tests, Windows-target check, release build — all PASS |
| Tauri backend | fmt, clippy, 4 tests, check — all PASS |
| Node agent | fmt, clippy, 7 tests, release build — all PASS |
| API | typecheck, 24 tests (5 files), `npm audit --omit=dev` 0 vulnerabilities — all PASS |
| Infra templates/systemd | PASS |
| Secret scan / placeholder scan / `git diff --check` | PASS (no secrets, no TODO/FIXME, clean diff) |
| CI workflow syntax | 5 workflows parse; security workflow added |

Full command/exit-code table: [`TEST-MATRIX.md`](TEST-MATRIX.md); raw log:
[`evidence/local-acceptance.log`](evidence/local-acceptance.log).

## 3. Work completed in this acceptance pass

- Verified the baseline branch and all three expected commit hashes exactly; working tree was clean.
- Created `release/rc-final-acceptance` (no destructive operations, `main` untouched).
- Hardened CI: least-privilege `permissions: contents: read`, per-ref `concurrency`, CI now runs on
  `security/**` and `release/**` pushes (not only `main`), `cargo test --locked` in helper/agent jobs,
  and a new `security.yml` running gitleaks, `cargo audit` over all three lockfiles, and `npm audit`.
- Added the authoritative capability matrix ([`docs/capability-matrix.md`](../../docs/capability-matrix.md))
  separating VERIFIED / IMPLEMENTED / NOT IMPLEMENTED per platform.
- Added a reproducible local acceptance runner and this evidence pack.
- No product code was rewritten; working subsystems were preserved.

## 4. Findings status (no severity was lowered to pass)

| Finding | Severity | Status |
|---|---|---|
| UR-01 systemd agent restart | High | FIXED (source + regression test); live VM evidence preserved from earlier campaign |
| UR-02 reachability truthfulness | Medium | FIXED, unit-verified (T4) |
| UR-03 device list / suspension / audit | Medium | FIXED, integration-verified (T16) |
| UR-04 lockfile + CI coverage | Medium | FIXED for lockfiles and workflow definition; CI execution BLOCKED |
| UR-05 Android F-1…F-9 | High | FIXED in source; JVM + device execution BLOCKED |
| UR-06 Windows W1–W12 | High | FIXED in source; 21 policy tests PASS; Windows runtime BLOCKED |
| UR-07/F-10 expired-session restore | High | FIXED in source; 13 JVM tests written, execution BLOCKED |
| UR-08 admin audit attribution | High | FIXED, integration-verified |
| UR-09 IPC/UI hardening | Medium | FIXED; schema tests PASS, Windows pipe runtime BLOCKED |

## 5. Release classification

**NO-GO.** Not "restricted testing only": the contract makes any blocked critical platform runtime test,
kill-switch test, DNS/IP-leak test, or privileged-helper security test an automatic NO-GO. The correct
next step is to run the existing Windows and Android suites on their real runtimes, then re-issue this
report with execution evidence.

## 6. Evidence index

| File | Contents |
|---|---|
| [`TEST-MATRIX.md`](TEST-MATRIX.md) | executed commands, exit codes, blocked tests, finding→test map |
| [`PLATFORM-MATRIX.md`](PLATFORM-MATRIX.md) | per-platform, per-OS support and verification status |
| [`SECURITY-REVIEW.md`](SECURITY-REVIEW.md) | adversarial review, boundaries, residual risk |
| [`BETA-READINESS.md`](BETA-READINESS.md) | gate matrix and blocking conditions |
| [`KNOWN-LIMITATIONS.md`](KNOWN-LIMITATIONS.md) | documented limitations |
| [`CI-RESULTS.md`](CI-RESULTS.md) | workflow inventory, hardening, execution status |
| [`RECOVERY-PROCEDURES.md`](RECOVERY-PROCEDURES.md) | operator recovery for firewall, service, tunnel, API |
| [`evidence/local-acceptance.log`](evidence/local-acceptance.log) | raw output of every local check |
| [`evidence/todo-scan.log`](evidence/todo-scan.log) | placeholder scan |
| [`run-local-acceptance.sh`](run-local-acceptance.sh) | reproduction script |

## 7. To convert this to RELEASE CANDIDATE

1. `windows-latest` run of `desktop.yml` (helper 33+8 tests incl. Windows-only, Tauri 4 tests) with the
   job URL recorded.
2. Windows VM scenario run: install → connect → kill switch → corrupt journal → reboot recovery →
   uninstall; capture `netsh`/profile snapshots before and after.
3. Android CI run (`testDebugUnitTest lintDebug`) with URL, plus one device/emulator pass of the nine
   lease scenarios and a real handshake/DNS/IPv6 check.
4. Re-run the two-VM Linux lab and attach packet captures, route/firewall/DNS snapshots.
5. Only then change the decision; nothing here may be upgraded to PASS without that evidence.
