# Encling — Phase 4.1 Security Verification & Acceptance Report

- **Date**: `2026-12-02`
- **Repository**: `https://github.com/johan-droid/encling`
- **Branch / HEAD SHA**: `main` @ `7e8225f4ac65747dc2dc8d71d4e78a22d8ad31f9` (plus local Phases 1–4 & 4.1 working-tree changes; nothing pushed, merged, released, or deployed)
- **Evidence Directory**: [security/phase-4.1/evidence/](file:///home/ashutoshsahoo/Downloads/Encling%20/encling/security/phase-4.1/evidence)
  - Baseline: [baseline.md](file:///home/ashutoshsahoo/Downloads/Encling%20/encling/security/phase-4.1/baseline.md)
  - Lab Setup: [lab-setup.md](file:///home/ashutoshsahoo/Downloads/Encling%20/encling/security/phase-4.1/lab-setup.md) + [launch-vm-lab.sh](file:///home/ashutoshsahoo/Downloads/Encling%20/encling/security/phase-4.1/launch-vm-lab.sh)
  - Defect Register: [defect-register.md](file:///home/ashutoshsahoo/Downloads/Encling%20/encling/security/phase-4.1/defect-register.md)
  - Raw Logs: [verification-run.log](file:///home/ashutoshsahoo/Downloads/Encling%20/encling/security/phase-4.1/evidence/verification-run.log), [privilege-probes.log](file:///home/ashutoshsahoo/Downloads/Encling%20/encling/security/phase-4.1/evidence/privilege-probes.log)

---

## 1. Release Gate Decision: **NO-GO**

Private beta is **NO-GO**. Although all API, Rust `node-agent`, Rust desktop `helper`, and static infra unit/template tests pass (`30/30` automated checks across 3 components + static checks), **all live OS/network/VM/packet-capture/Android/Windows acceptance tests are BLOCKED** by missing environment dependencies (`qemu-system-x86_64`/`cloud-localds`, root/`CAP_NET_ADMIN`/`wg`, JDK/Android SDK/device, and a Windows 10/11 host). Per gate rules, unit/mock tests never substitute for real OS and packet-capture evidence.

---

## 2. Executed Commands & Observed Results

| Component / Check | Command | Classification | Result |
|---|---|---|---|
| Infra Static Checks | `./infra/test-infra-templates.sh` | **PASS** (Static) | Shell syntax (`bash -n`), `nftables.conf.tmpl` NIC rendering, systemd hardening & `ExecStartPre`/`EnvironmentFile` ordering, `ip-freebind: yes`, `git grep` secret scan |
| Control Plane API | `cd apps/api && npm run typecheck && npm test` | **PASS** (Unit/SQLite) | `tsc --noEmit` exit `0`; `vitest run` **4 files, 14/14 passed** |
| Rust Node Agent | `cd apps/node-agent && cargo test && cargo build` | **PASS** (Unit/Build) | **6/6 passed**, clean build |
| Desktop Helper (Linux) | `cd apps/desktop/helper && cargo test && cargo build` | **PASS** (Unit/Build) | **10/10 passed** (incl. `regression_corrupt_helper_state_fails_closed_with_strict_killswitch`), clean build |
| Desktop Tauri Backend | `cd apps/desktop/src-tauri && cargo check` | **PASS** (Compile) | Clean check on `x86_64-unknown-linux-gnu` |
| Privileged Linux Netlink/Capture | `ip link add dev encling_test0 type wireguard`; `tcpdump -c 1 -i any`; `nft -c -f` | **BLOCKED** | `Operation not permitted` (`uid=1000`, `NO_SUDO`, no `wg`) |
| Two-VM Ubuntu 24.04 Lab | `launch-vm-lab.sh` | **BLOCKED** | `qemu-system-x86_64` and `cloud-localds` not installed |
| Android Gradle / Emulator / Phone | — | **BLOCKED** | `java`, `gradle`, `adb`, and Android SDK not installed |
| Windows MSVC Build & Host Tests | — | **BLOCKED** | Linux-only host; no Windows 10/11 machine or cross-compiler |

---

## 3. Defects Found & Remediations Applied in Phase 4.1

1. **DEFECT-41-01 (CRITICAL)**: `recover_persisted_state` ignored corrupt `/var/lib/encling/helper-state.json` (KS-13), leaving networking unrestricted; `encling-helper.service` `Type=simple` could also race `network-pre.target` before `nft -f -` applied.
   - **Fix**: Fail closed on corrupt state (`killswitch = true`, strict endpoint-less drop); added `--recover-firewall`, `ExecStartPre`, and `shutdown.target` ordering; verified with `regression_corrupt_helper_state_fails_closed_with_strict_killswitch`.
2. **DEFECT-41-02 (HIGH)**: `unbound.conf` bound `10.8.0.1` without `ip-freebind: yes` or `After=wg-quick@wg0.service`, risking boot-time DNS failure on VM reboot.
   - **Fix**: Added `ip-freebind: yes` in [unbound.conf](file:///home/ashutoshsahoo/Downloads/Encling%20/encling/infra/unbound.conf) and `unbound.service.d/encling.conf` drop-in in [provision-node.sh](file:///home/ashutoshsahoo/Downloads/Encling%20/encling/infra/provision-node.sh).
3. **DEFECT-41-04 (HIGH)**: Android `EnclingTunnel.getLockdownStatus()` falsely inferred `lockdownActive = true` from `!NET_CAPABILITY_NOT_VPN`.
   - **Fix**: Changed `lockdownActive` to `Boolean?` (`null` when OS lockdown cannot be verified outside `VpnService.isLockdownEnabled()`).

---

## 4. Phase D Kill-Switch Matrix (`KS-01` – `KS-18`)

| Scenario | Classification | Notes / Evidence |
|---|---|---|
| **KS-01** Enable kill switch before connect | **BLOCKED** (Live) / **PASS** (Unit) | Live `nft` blocked (`NO_SUDO`); logic verified by `regression_preconnect_killswitch_arms_before_tunnel_up_and_persists_durably` |
| **KS-02** Attempt IPv4 traffic before connect | **BLOCKED** | Requires privileged Linux VM (`VM B`) + `curl` + `tcpdump` |
| **KS-03** Attempt IPv6 traffic before connect | **BLOCKED** | Requires privileged Linux VM (`VM B`) + `curl -6` + `tcpdump` |
| **KS-04** Attempt DNS before connect | **BLOCKED** | Requires privileged Linux VM (`VM B`) + `dig` + `tcpdump` |
| **KS-05** Connect tunnel & verify traffic | **BLOCKED** | Requires VM A + VM B + `wg` |
| **KS-06** Disconnect while kill switch armed | **BLOCKED** | Live disconnect requires VM; note `apply_disconnect` currently disables `killswitch = false` on explicit disconnect (documented behavior) |
| **KS-07** Kill helper process forcibly (`SIGKILL`) | **BLOCKED** | Requires live VM (`table inet encling_ks` lives in kernel `nftables`, independent of helper PID) |
| **KS-08** Stop WireGuard interface unexpectedly | **BLOCKED** | Requires live VM |
| **KS-09** Make VPN endpoint unreachable | **BLOCKED** | Requires live VM |
| **KS-10** Change physical network interface | **BLOCKED** | Requires live VM |
| **KS-11** Restart helper | **BLOCKED** (Live) / **PASS** (Unit) | Persisted recovery verified in `regression_killswitch_nft_and_persistence_across_helper_restart` |
| **KS-12** Reboot client VM | **BLOCKED** | `ExecStartPre=--recover-firewall` + `/var/lib/encling/helper-state.json` ready for live VM test |
| **KS-13** Corrupt/remove persisted helper state | **BLOCKED** (Live) / **PASS** (Unit) | Corrupt JSON fails closed in `regression_corrupt_helper_state_fails_closed_with_strict_killswitch` |
| **KS-14** Partial firewall installation failure | **BLOCKED** (Live) / **PASS** (Unit) | Windows/Linux error propagation & cleanup verified via `FakeNetRunner` |
| **KS-15** Failed route installation & rollback | **BLOCKED** (Live) / **PASS** (Unit) | Verified in `regression_partial_network_config_failure_rolls_back_and_cleans_key` |
| **KS-16** Access VPN endpoint during strict mode | **BLOCKED** | Only `udp dport <ep_port>` to `<ep_ip>` is permitted by `table inet encling_ks` |
| **KS-17** Disable kill switch normally | **BLOCKED** | Requires live VM |
| **KS-18** Uninstall helper & verify cleanup | **BLOCKED** | Packaging/uninstaller hook not yet executed on live OS |

---

## 5. Platform & Infrastructure Acceptance Summaries

### Linux Acceptance: **BLOCKED** (for live networking)
- **Unit & compile checks**: **PASS** (`helper` 10/10, `src-tauri` `cargo check`, `node-agent` 6/6).
- **Live data-plane, `wg show`, `ip route`/`ip rule`, `resolvectl`, `tcpdump`, IPv4/IPv6/DNS leaks, reboot**: **BLOCKED** (`Operation not permitted`, no `wg` or QEMU/VM binary).
- **IPv6 Design Finding**: Linux blackholes IPv6 (`ip -6 route replace blackhole default table 51820` + `nftables` `meta nfproto ipv6 drop` on exit node). IPv6 is **intentionally blocked**, not tunneled to public IPv6.

### Android Acceptance: **BLOCKED**
- Gradle, JDK 17, Android SDK, and `adb` are absent locally. Build, unit tests (`TunnelConfigAndHandshakeTest.kt`), instrumentation tests, Wi-Fi ↔ cellular handoff, process death, reboot, Keystore invalidation, and Always-on lockdown are all **BLOCKED**.
- **IPv6 Design Finding**: Android assigns ULA `fd00:10:8::<octet>/128` + `::/0` in `AllowedIPs` so Android `VpnService` captures IPv6 into the tunnel where the exit node drops it (`meta nfproto ipv6 drop`), preventing physical-NIC IPv6 leaks; live device verification pending.

### Windows Acceptance: **BLOCKED**
- No Windows 10/11 host or `mingw-w64` cross-compiler locally. Native compilation, `CreateNamedPipeW` SDDL ACLs, runtime token ACLs, `wireguard.exe` service lifecycle, `netsh` firewall policy preservation, helper crash, reboot, and installer cleanup hooks are all **BLOCKED**.

### Infrastructure Acceptance: **BLOCKED** (for live VM provisioning)
- **Control Plane & Static Infra**: **PASS** (`api` 14/14, `test-infra-templates.sh` pass).
- **Live Ubuntu 24.04 VM provisioning, reboot, live `nft`/`unbound`/`wg0`, real peer accounting & expiry**: **BLOCKED** (no VM hypervisor binary or root privileges locally).

---

## 6. Required Steps Before Re-Running Gate for Beta
1. Install `qemu-system-x86_64` + `cloud-image-utils` on a KVM-capable Linux host and execute [launch-vm-lab.sh](file:///home/ashutoshsahoo/Downloads/Encling%20/encling/security/phase-4.1/launch-vm-lab.sh) to run Phases C–G (`KS-01`–`KS-18`, `tcpdump` captures, `curl`/`dig` leak checks, and VM reboot tests).
2. Run `./gradlew testDebugUnitTest connectedDebugAndroidTest` on a physical Android 8+ device with Wi-Fi + cellular SIM to verify Phase H.
3. Build and test `encling-helper` + `encling-desktop` natively on Windows 10/11 with WireGuard installed and add MSI/NSIS uninstall cleanup hooks to verify Phase I.
4. Resolve Cloudflare §2.2.1(j) terms confirmation and India CERT-In compliance position before provisioning any staging/production Cloudflare Workers/D1 resources.
