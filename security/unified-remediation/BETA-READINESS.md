# Encling — Private Beta Readiness & Gate Evaluation

**Final Cross-Platform Private Beta Decision**: **NO-GO**

Per Section 19 decision rules, cross-platform private beta **cannot** be approved while Android and Windows live runtime validation remain unexecuted and Windows helper/firewall defects (`W3`–`W12`) remain open. Linux server + Linux client + Control-Plane API are verified and ready for isolated Linux operator testing only.

## Validation Gates (A–H)

| Gate | Scope | Status | Basis & Evidence |
|---|---|---|---|
| **Gate A — Linux Node** | Provisioning, WireGuard, NAT, DNS, firewall, reboot, agent `BindsTo`+`IFF_UP` reconciliation | **PASS** | [03-ur01-systemd-restart.log](file:///home/ashutoshsahoo/Downloads/Encling%20/encling/security/unified-remediation/evidence/03-ur01-systemd-restart.log), [04-ur01-redeploy-verify.log](file:///home/ashutoshsahoo/Downloads/Encling%20/encling/security/unified-remediation/evidence/04-ur01-redeploy-verify.log), Phase 4.3/4.4 VM A logs |
| **Gate B — Linux Client** | `encling-helper`, IPC auth, tunnel lifecycle, strict kill switch, DNS/IPv6, `reachable` probe, crash/reboot | **PASS** | [08-live-ws-b-c-i.log](file:///home/ashutoshsahoo/Downloads/Encling%20/encling/security/unified-remediation/evidence/08-live-ws-b-c-i.log), Phase 4.4 Stage 2–3 logs + pcaps |
| **Gate C — API & Reconciliation** | PKCE token, devices (`GET`/`POST`/`DELETE`), sessions, agent sync, usage, admin suspension + `audit_log`, idempotency | **PASS** (external OAuth **BLOCKED**) | [08-live-ws-b-c-i.log](file:///home/ashutoshsahoo/Downloads/Encling%20/encling/security/unified-remediation/evidence/08-live-ws-b-c-i.log), [09-final-verification.log](file:///home/ashutoshsahoo/Downloads/Encling%20/encling/security/unified-remediation/evidence/09-final-verification.log) (`15/15` + `tsc`) |
| **Gate D — Android** | Genuine Android build, physical-device tunnel, DNS/IPv6, kill switch, reboot/network switch | **BLOCKED** | Source fixes + unit tests written ([findings-android.md](file:///home/ashutoshsahoo/Downloads/Encling%20/encling/security/unified-remediation/findings-android.md)); no JDK/Android SDK/device on host |
| **Gate E — Windows** | Genuine Windows build, WireGuard service, firewall restoration, DNS/IPv6, kill switch, reboot | **BLOCKED** | `W1`/`W2` fixed; `W3`–`W12` open ([findings-windows.md](file:///home/ashutoshsahoo/Downloads/Encling%20/encling/security/unified-remediation/findings-windows.md)); no Windows host/VM |
| **Gate F — Lifecycle** | Upgrade, persistence, failure recovery, uninstall cleanup, key handling | **PASS (Linux)** / **BLOCKED (Android/Windows)** | Linux restart/upgrade with KS armed & disconnect cleanup verified in [08-live-ws-b-c-i.log](file:///home/ashutoshsahoo/Downloads/Encling%20/encling/security/unified-remediation/evidence/08-live-ws-b-c-i.log) |
| **Gate G — Security** | Threat model, adversarial testing, dependency audit, secret scan, residual risk | **PASS (Linux/API)** / **OPEN (Windows W3–W12)** | `npm audit` `0 vulnerabilities`, `NO_PRIVATE_KEYS_OR_TOKENS_FOUND=true`, [THREAT-MODEL.md](file:///home/ashutoshsahoo/Downloads/Encling%20/encling/security/unified-remediation/THREAT-MODEL.md) |
| **Gate H — Beta Readiness** | Self-hosted docs, runbook, recovery, cross-platform gate completion | **FAIL / NO-GO** | Docs & CI updated; blocked by unexecuted Gates D & E and open Windows findings `W3`–`W12` |

## Prerequisites to Reach GO
1. Run `.github/workflows/android.yml` (`gradle testDebugUnitTest lintDebug`) and execute all 17 live Android device tests on physical Android hardware.
2. Remediate Windows findings `W3`–`W12` in `apps/desktop/helper/src/main.rs` and `apps/desktop/src-tauri`, run `windows-latest` CI, and execute all 17 live Windows tests on a Windows 10/11 host/VM.
3. Verify Google/GitHub OAuth redirects against a staging Worker with real OAuth client credentials.
