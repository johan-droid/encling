# Known Limitations — Release Candidate

Consolidated, non-duplicated register for the acceptance decision. Each entry states whether it is a
product limitation, an environment limitation, or an accepted residual risk.

## A. Environment limitations (this acceptance host)

| ID | Limitation | Consequence | Resolution |
|---|---|---|---|
| E1 | Linux only; no Windows OS/VM | Windows runtime tests, service/boot/firewall/pipe behaviour unproven | `windows-latest` runner or Windows VM |
| E2 | No MinGW linker/resource compiler | Tauri Windows build and Windows test-binary link fail | install `mingw-w64`, or build on Windows |
| E3 | No JDK 17, Android SDK, Gradle wrapper, emulator/device | Android cannot be compiled, linted or run | Temurin 17 + SDK + Gradle 8.10.2 + device/AVD |
| E4 | QEMU lab images absent | Live Linux tunnel/DNS/kill-switch/leak scenarios not re-run | restore lab images or accept earlier evidence explicitly |
| E5 | No GitHub network/API | No CI run URLs or job results to cite | run CI from a networked host |

## B. Product limitations (by design or not implemented)

| ID | Limitation | Impact | Status |
|---|---|---|---|
| P1 | IPv6 tunnelling unsupported | Windows blocks IPv6 egress; Android captures `::/0` without a verified IPv6 data path; no dual-stack claim | Documented; must not be marketed as IPv6 support |
| P2 | No split tunnelling | All traffic follows the tunnel policy | Not implemented |
| P3 | No multi-hop/relay chaining | Single node hop | Not implemented |
| P4 | Android has no in-app kill switch | Relies on OS always-on/lockdown | Documented |
| P5 | Windows kill switch still applies policy through localized `netsh` | A failed apply is detected and fails closed, but a kernel WFP callout would be stronger | Accepted residual |
| P6 | Watchdog runs inside the helper process | Helper death is recovered only at boot via `EnclingFirewallRecovery` | Accepted residual |
| P7 | No public signup, billing or hosted infrastructure | Self-hosted, invitation-only by design | Intended |
| P8 | Single IPv4 DNS server advertised by the API | IPv6 DNS requires an API/infra change | Out of scope |
| P9 | No `GET`-based device inventory reconciliation beyond `GET /v1/devices` polling semantics | Clients detect deletion only via failed session creation | Documented |
| P10 | Android Keystore master key not bound to user authentication | Credential change does not invalidate the key | Documented trade-off for background restore |
| P11 | Admin bootstrap requires out-of-band `ENROLL_ADMIN_TOKEN` (≥32 chars) | No default credentials; operator must provision | Intended |

## C. Verification limitations that are not product limitations

| ID | Item | Status |
|---|---|---|
| V1 | Windows-only helper tests (8) | Compiled for Windows, not executed |
| V2 | Android JVM tests (24 across 3 files) | Written, not compiled here |
| V3 | Windows/Android live VPN behaviour | Not observed |
| V4 | CI execution of the hardened workflows | Not observed |
| V5 | Performance/throughput/latency measurements under loss | Not measured in this pass; no numbers are claimed |
| V6 | Third-party penetration test | Not performed |

## D. What must not be claimed publicly

- That the Windows or Android client is "tested" or "supported" beyond source implementation.
- That the kill switch is kernel-enforced or survives helper termination instantly.
- That the product provides anonymity or protects against a local administrator.
- Any throughput or battery figure; none was measured in this pass.
- That CI is green; no run was observed.
