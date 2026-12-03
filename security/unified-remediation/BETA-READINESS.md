# Private Beta Readiness — Gate Matrix

**Decision**: **NO-GO** for a cross-platform private beta.
**Baseline**: `main` @ `6b8a0f4ee7956e7e0e62b064b35be4cdde61ff0e`
**Branch**: `security/remediation-w3-w12-android-api-audit`

The decision is not a judgement about the code changes, which are implemented and covered by
regression tests; it is about what could actually be **executed and observed** in this environment.
Nothing was pushed, deployed, or released.

## Gate matrix

| Gate | Requirement | Status | Evidence / blocker |
|---|---|---|---|
| G1 | Linux node agent restarts with `wg-quick@wg0` and refuses health sync when `wg0` is down | PASS | `evidence/03-ur01-systemd-restart.log`, `04-ur01-redeploy-verify.log` |
| G2 | Linux helper reports reachable only with fresh handshake + TCP/53 probe | PASS | `evidence/10-…log` (`33 passed`) |
| G3 | API typecheck, tests, dependency audit | PASS | `npm run typecheck`, `npm test` 24/24, `npm audit --omit=dev` 0 vulnerabilities |
| G4 | Infra templates still render valid units/scripts | PASS | `./infra/test-infra-templates.sh` exit 0 |
| G5 | Windows helper compiled for the Windows target, Windows-only tests compiled | PASS (compile) | `cargo check --target x86_64-pc-windows-gnu --all-targets` |
| G6 | Windows helper Windows-only tests **executed** on a real Windows host | **BLOCKED** | Linux host; must run on `windows-latest` (`desktop.yml` `helper-test`) or a Windows 10/11 VM with WireGuard for Windows + admin |
| G7 | Windows firewall apply/restore verified against real `netsh`/PowerShell and localized OS output | **BLOCKED** | same as G6 |
| G8 | Windows service/boot recovery observed across a reboot; uninstall leaves no residual state | **BLOCKED** | same as G6 |
| G9 | Windows pipe client SID / SQOS verified with a second low-privilege user | **BLOCKED** | same as G6 |
| G10 | Android JVM unit tests compiled and run (`gradle testDebugUnitTest`) | **BLOCKED** | no JDK 17, Android SDK, Gradle wrapper; authoritative path is `.github/workflows/android.yml` |
| G11 | Android device/emulator: restore after process death, reboot, lease expiry, DNS, kill switch | **BLOCKED** | no device/emulator; requires a physical device or emulator with `VpnService` |
| G12 | Android `lintDebug` clean | **BLOCKED** | same as G10 |
| G13 | UI never reports `Connected` without a verified `reachable` reply | PASS (source + unit-level schema tests) | `apps/desktop/src/app.js`, `src-tauri` `ipc_schema` tests |
| G14 | No tracked secrets / private keys | PASS | tracked-file grep |
| G15 | No breaking schema/API changes requiring migration of deployed data | PASS | additive migration `0005_admin_identity.sql`; existing endpoints unchanged |
| G16 | Rollback plan for the deployment runbook | PARTIAL | code is additive/non-destructive; admin bootstrap requires `ENROLL_ADMIN_TOKEN` provisioning |

## Blocking conditions in plain terms

1. Windows runtime tests and every Windows OS interaction must run on `windows-latest`, which this
   environment cannot supply. Compilation proves the tests build for Windows; only execution proves the
   firewall, service, boot recovery, and pipe behaviour.
2. Android unit tests and device scenarios need JDK 17 + Android SDK + device/emulator. CI
   (`android.yml`) provides the JVM path; device behaviour requires hardware.

Until G6–G9 and G10–G12 pass on their respective real runtime, the beta gate remains **NO-GO**,
because firewall, recovery, and Android VPN behaviour are the product's security boundary.
