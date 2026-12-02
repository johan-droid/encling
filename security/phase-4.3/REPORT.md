# ENCLING PHASE 4.3 — REAL LINUX VPN DATA-PLANE VALIDATION REPORT

- **Repository**: `https://github.com/johan-droid/encling`
- **Branch / Commit**: `main` @ `948db14e44b3b840dd52729bec46d35068ef7ab3`
- **Environment**: Isolated QEMU/KVM lab (`encling-node-vm` on `127.0.0.1:2221` / `10.99.0.10`, `encling-client-vm` on `127.0.0.1:2222` / `10.99.0.20`, both Ubuntu 24.04.5 LTS)

---

## Validation Matrix

| Test Area | Result | Summary & Evidence |
|---|---|---|
| Lab readiness & isolation | **PASS** | Both Ubuntu 24.04.5 LTS VMs booted (`cloud-init` done), L2 connectivity `10.99.0.20 <-> 10.99.0.10` (`0%` loss, `0.664 ms` avg RTT), host networking verified identical (`HOST_NETWORK_UNCHANGED=true`). |
| VM A node provisioning (`infra/provision-node.sh`) | **PASS** (after fix) | `wg0` (`10.8.0.1/24`, UDP `51820`), `nftables` (`table inet encling` on `ens3`), `unbound` (`10.8.0.1:53`), `encling-agent.service` active, private keys `0600`. Initial bug in Unbound restart and `verify-node.sh` fixed. |
| VM B helper build & daemon (`encling-helper`) | **PASS** (note Cargo.lock) | Built `apps/desktop/helper` release binary inside VM B (`rustc 1.75.0` / `cargo 1.75.0`, removing v4 `Cargo.lock` in VM build copy), installed `encling-helper.service`, socket `/run/encling.sock` + token `/run/encling-helper.token` (`0640`). |
| Helper IPC authentication | **PASS** | Invalid token rejected (`{"ok": false, "state": "unauthorized", "error": "unauthorized helper request"}`); valid token accepted for `status`, `connect`, and `disconnect`. |
| Real WireGuard tunnel & handshake | **PASS** | `connect` brought up `encling0` (`10.8.0.2/32` -> `10.99.0.10:51820`), established Noise handshake (`lastHandshake: 1796234130`), `ping -c 3 10.8.0.1` `0%` loss (`0.493-1.567 ms`). |
| Linux routing & policy rules (`ip rule` / `ip route`) | **PASS** | `ip route get 10.8.0.1` & `ip route get 1.1.1.1` resolved to `dev encling0 table 51820 src 10.8.0.2`; endpoint `10.99.0.10` stayed on `ens4`. |
| DNS routing & Unbound resolution | **PASS** | `resolvectl query example.com` resolved via `-- link: encling0`; `encling0.pcap` showed `10.8.0.2 -> 10.8.0.1.53` queries & answers; `ens4.pcap` showed encrypted UDP `51820`; `ens3` captured `0` DNS packets. |
| IPv4 data-plane transfer & MTU | **PASS** | Transferred 262,144 bytes over `http://10.8.0.1:18080/payload.bin` with matching SHA-256 (`054e4a2a41ae5dc52400b1188307b717f5297f09ae5c77a57692b0fc5c42b594`); VM B `wg show` incremented `892 B -> 276.04 KiB rx`, `964 B -> 16.70 KiB tx`. PMTU verified (`1392` B succeeds, `1472` B rejected at `mtu=1420`). |
| IPv6 leak prevention (tunnel up) | **PASS** | `ip -6 route get 2606:4700:4700::1111` -> `RTNETLINK answers: Invalid argument`; `ping -6` -> `ping: connect: Invalid argument`; `curl -6` -> `Couldn't connect to server`; `0` IPv6 packets on `ens3`. |
| Zero `ens3` bypass / packet capture verification | **PASS** | `tcpdump -U -i ens3 'not port 22'` during active `curl -4`, `dig`, and `ping -6`: `0 packets captured, 0 packets received by filter`. |
| External egress path through VM A NAT | **PASS** (shared-NAT caveat) | `curl -4 https://example.com` succeeded (`http_code=200`, `size=577`) via `VM B encling0 -> VM A wg0 -> VM A ens3 masquerade (10.0.2.15)` as proven by `vma-wg0.pcap` and `vma-ens3.pcap`. Independent public-IP distinction (`client IP != node IP`) is **BLOCKED** by QEMU user-mode slirp sharing the host's public IP (`49.37.114.56`). |
| Disconnect & network restoration | **PASS** | `disconnect` removed `encling0`, `table 51820` IPv4/IPv6 rules, and restored `resolvectl` cleanly. |
| Kill switch (`encling_ks`) & failure/reboot injection | **NOT RUN** | Kept out of Phase 4.3 to preserve QEMU `ens3` SSH control channel (`10.0.2.15:22`); deferred to dedicated kill-switch/resilience phase. |
| Control-plane API peer reconciliation | **NOT RUN** | Client peer (`10.8.0.2/32`) registered via `sudo wg set wg0 peer ...` on VM A because no control-plane API ran at `10.99.0.10:8787` in Phase 4.3. |

---

## Defects & Engineering Findings Discovered During Validation

1. **Provisioning service-restart & DNS verification bug (`infra/provision-node.sh`, `infra/verify-node.sh`) — Fixed**:
   - **Symptom**: During the first VM A provision, `verify-node.sh` printed `;; communications error to 10.8.0.1#53: connection refused` yet exited `0`. `ss -ulnp` showed `unbound` bound only to `127.0.0.1:53` / `[::1]:53`.
   - **Root cause**: `unbound` started during Ubuntu package installation before `/etc/unbound/unbound.conf.d/encling.conf` was written, so `systemctl enable --now unbound` was a no-op; simultaneously, `dig ... | head -n 3` masked `dig`'s exit status under `set -euo pipefail`.
   - **Fix**: Updated [provision-node.sh](file:///home/ashutoshsahoo/Downloads/Encling%20/encling/infra/provision-node.sh) to explicitly `systemctl restart` `nftables`, `unbound`, and `encling-agent.service` after writing configs, and updated [verify-node.sh](file:///home/ashutoshsahoo/Downloads/Encling%20/encling/infra/verify-node.sh) to assert `ss -ulnp | grep -q "10.8.0.1:53"` and capture `dig +time=5 +tries=2 @10.8.0.1 example.com +short` directly before printing. Re-running `provision-node.sh` inside VM A passed with `All node health checks passed.`, and `./infra/test-infra-templates.sh` passed.
   - **Residual note**: On cold DNSSEC cache immediately after Unbound restart, `dig` try 1 timed out once before try 2 returned valid `example.com` A records.
2. **Helper Cargo lockfile v4 incompatibility on Ubuntu 24.04 (`apps/desktop/helper/Cargo.lock`) — Observed**:
   - Ubuntu 24.04's packaged `cargo 1.75.0` fails to parse `Cargo.lock` (`lock file version 4 requires -Znext-lockfile-bump`). Building inside VM B succeeded cleanly after removing `Cargo.lock` in VM B's build copy (`cargo build --release`, 20.01s). Repository `Cargo.lock` was left untouched.
3. **`systemd-resolved` `+DefaultRoute` remains on `ens3` alongside `encling0` — Observed**:
   - `resolvectl status` shows `DNS Domain: ~.` on `encling0` (`10.8.0.1`), which directed all observed DNS lookups through `encling0` (`0` DNS packets on `ens3`). However, `ens3` retains `+DefaultRoute` (`10.0.2.3`), which should be evaluated under tunnel-failure scenarios if fallback queries could occur without kill switch enabled.

---

## Evidence Files

All logs were inspected to confirm no WireGuard or Ed25519 private keys appear:
- [host-before.log](file:///home/ashutoshsahoo/Downloads/Encling%20/encling/security/phase-4.3/evidence/host-before.log)
- [vm-a-provision.log](file:///home/ashutoshsahoo/Downloads/Encling%20/encling/security/phase-4.3/evidence/vm-a-provision.log)
- [vm-a-verify.log](file:///home/ashutoshsahoo/Downloads/Encling%20/encling/security/phase-4.3/evidence/vm-a-verify.log)
- [vm-b-build.log](file:///home/ashutoshsahoo/Downloads/Encling%20/encling/security/phase-4.3/evidence/vm-b-build.log)
- [vm-b-setup.log](file:///home/ashutoshsahoo/Downloads/Encling%20/encling/security/phase-4.3/evidence/vm-b-setup.log)
- [vm-b-connect-routing.log](file:///home/ashutoshsahoo/Downloads/Encling%20/encling/security/phase-4.3/evidence/vm-b-connect-routing.log)
- [vm-b-dns-ipv6.log](file:///home/ashutoshsahoo/Downloads/Encling%20/encling/security/phase-4.3/evidence/vm-b-dns-ipv6.log)
- [vm-ab-dataplane.log](file:///home/ashutoshsahoo/Downloads/Encling%20/encling/security/phase-4.3/evidence/vm-ab-dataplane.log)
- [vm-ab-external-egress.log](file:///home/ashutoshsahoo/Downloads/Encling%20/encling/security/phase-4.3/evidence/vm-ab-external-egress.log)
- [vm-b-zero-leak-proof.log](file:///home/ashutoshsahoo/Downloads/Encling%20/encling/security/phase-4.3/evidence/vm-b-zero-leak-proof.log)
- [network-topology.md](file:///home/ashutoshsahoo/Downloads/Encling%20/encling/security/phase-4.3/network-topology.md)
