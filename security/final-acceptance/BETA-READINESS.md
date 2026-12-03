# Private Beta Readiness — Final Gates

**Decision: NO-GO.** A private beta requires the platform gates below; three of them are blocked by the
absence of a Windows host, an Android toolchain/device, and the Linux lab VMs. Nothing was pushed,
deployed or released.

| Gate | Requirement | Status | Evidence or exact blocker |
|---|---|---|---|
| G1 | API builds, typechecks, tests, dependency audit clean | PASS | `EXIT(api-*)=0`, 24/24 tests, 0 vulnerabilities |
| G2 | Admin authorization + stable audit attribution, atomic with state change | PASS | `audit.test.ts` 9 tests, rollback test |
| G3 | Device revocation / account suspension enforced across API paths | PASS | `remediation.test.ts`, `security.test.ts` |
| G4 | Node agent builds/tests, refuses sync when `wg0` is down, infra templates valid | PASS | agent 7 tests, `test-infra-templates.sh` |
| G5 | Helper (Linux path) tests and truthful reachability | PASS | 33 tests, `EXIT(helper-test)=0` |
| G6 | Desktop UI/backend never reports `Connected` without verified helper state | PASS (unit/schema) | `ipc_schema` 3 tests, `app.js` guard |
| G7 | Windows helper builds for the Windows target | PASS (compile) | clippy + `cargo check --target x86_64-pc-windows-gnu` |
| G8 | Windows helper Windows-only tests execute on Windows | **BLOCKED** | no Windows host; run `desktop.yml` on `windows-latest` |
| G9 | Windows firewall apply/restore, corrupt journal, reboot recovery, uninstall residue | **BLOCKED** | same; Windows VM with WireGuard + admin |
| G10 | Windows pipe ACL/SID/SQOS with a second user | **BLOCKED** | same |
| G11 | Tauri Windows build | **BLOCKED** | `tauri-winres` cannot find `x86_64-w64-mingw32-windres` |
| G12 | Android unit tests + lint compile and pass | **BLOCKED** | no JDK 17 / SDK / Gradle; `android.yml` is authoritative |
| G13 | Android device: real tunnel, expiry, reboot restore, DNS, IPv6, revocation | **BLOCKED** | no device/emulator |
| G14 | Linux two-VM live tunnel/DNS/kill-switch/leak tests | **BLOCKED** | lab images absent on this host |
| G15 | No tracked secrets or placeholders | PASS | secret scan, `todo-scan.log` |
| G16 | CI workflows valid, least privilege, feature branches covered | PASS (definition) | 5 workflows parse; **execution BLOCKED** |
| G17 | Recovery procedures documented and consistent with code | PASS (docs) | `RECOVERY-PROCEDURES.md` |
| G18 | No critical/high issue left unaddressed in source | PASS (source) | see `SECURITY-REVIEW.md`; runtime proof still required |

## Blocking summary

A beta cannot start while G8–G14 are unexecuted: they cover privileged helper security, firewall
recovery, kill-switch/leak behaviour, and Android VPN lifecycle — the product's security boundary.

## Minimum path to "CONDITIONALLY READY — RESTRICTED TESTING ONLY"

1. Windows runner job green, with URL and logs.
2. One Windows VM scenario pass covering install → connect → kill switch → corrupt journal → reboot →
   uninstall, with profile snapshots.
3. Android CI green plus one device pass of the nine lease scenarios and a real tunnel/DNS check.
4. Linux lab re-run, or explicit acceptance of the preserved earlier evidence by the operator.
