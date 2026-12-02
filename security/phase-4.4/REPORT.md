# ENCLING PHASE 4.4 — ADVERSARIAL KILL-SWITCH, FAILURE-INJECTION AND API-RECONCILIATION REPORT

- **Repository**: `https://github.com/johan-droid/encling`
- **Base Commit**: `main` @ `948db14e44b3b840dd52729bec46d35068ef7ab3`
- **Environment**: Isolated Phase 4.2/4.3 QEMU/KVM VM Lab (`encling-node-vm` `10.99.0.10`, `encling-client-vm` `10.99.0.20`) with out-of-band VirtIO-serial `qemu-guest-agent` management channel (`-qga.sock`)
- **Private Beta Recommendation**: **NO-GO** (real Linux kill-switch, failure-recovery, and API reconciliation issues were found and fixed for Linux/API, while Android live tunnel/VPN, Windows live named-pipe helper/firewall, external multi-hop egress differentiation, and live external OAuth callback exchange remain unvalidated in Phase 4.4).

---

## Stage 1 — Baseline & Isolation

| Check | Result | Method, Observed Output & Evidence |
|---|---|---|
| Git & lab baseline | **PASS** | Inspected `main` @ `948db14e44b3b840dd52729bec46d35068ef7ab3`, VM A (`ens3`, `ens4`, `wg0`), VM B (`ens3`, `ens4`), and host network baseline; all Phase 4.3 artifacts preserved ([stage1-baseline.log](file:///home/ashutoshsahoo/Downloads/Encling%20/encling/security/phase-4.4/evidence/stage1-baseline.log), [host-before.log](file:///home/ashutoshsahoo/Downloads/Encling%20/encling/security/phase-4.4/evidence/host-before.log)). |
| Out-of-band management channel | **PASS** | VirtIO-serial `qemu-guest-agent` sockets configured in [lab-ctl.sh](file:///home/ashutoshsahoo/Downloads/Encling%20/encling/security/phase-4.2/lab-ctl.sh). While `table inet encling_ks` blocked `ssh -p 2222` (`Connection timed out during banner exchange`), VirtIO-serial QGA executed guest commands without weakening nftables rules ([stage2-states-1-4.log](file:///home/ashutoshsahoo/Downloads/Encling%20/encling/security/phase-4.4/evidence/stage2-states-1-4.log)). |
| Host network invariance | **PASS** | `diff -u security/phase-4.4/evidence/host-before.log <(ip -br link; ip route)` returned `0` (`HOST_NETWORK_UNCHANGED=true`, [stage5-regressions.log](file:///home/ashutoshsahoo/Downloads/Encling%20/encling/security/phase-4.4/evidence/stage5-regressions.log)). |
| VM A boot ordering (initial finding -> fixed) | **FAIL -> PASS** | Initial VM A reboot triggered `unbound.service: Found ordering cycle on wg-quick@wg0.service/start`, leaving `wg-quick@wg0` and `encling-agent.service` `inactive`. Fixed [provision-node.sh](file:///home/ashutoshsahoo/Downloads/Encling%20/encling/infra/provision-node.sh) and [verify-node.sh](file:///home/ashutoshsahoo/Downloads/Encling%20/encling/infra/verify-node.sh); post-fix reboot brought all 4 services `active` ([stage2-vm-a-systemd-cycle.log](file:///home/ashutoshsahoo/Downloads/Encling%20/encling/security/phase-4.4/evidence/stage2-vm-a-systemd-cycle.log)). |

---

## Stage 2 — Real Kill-Switch Validation (`encling-helper` Live VM Tests + Pcaps)

| State | Result | Observed Behavior & Packet-Capture Proof |
|---|---|---|
| 1. Disconnected + strict kill switch | **PASS** | `set_killswitch true` loaded `table inet encling_ks` (`policy drop`, `lo`, `encling0` only). `ssh` over `ens3` timed out (`BLOCKED_AS_DESIGNED`), `curl -4/-6`, `dig +tcp @10.0.2.3`, `dig @1.1.1.1`, `ping 10.99.0.10` all timed out (`100%` loss). Only 1 stale inbound TCP RST appeared on `ens3` and 1 VM A Router Solicitation on `ens4` ([stage2-states-1-4.log](file:///home/ashutoshsahoo/Downloads/Encling%20/encling/security/phase-4.4/evidence/stage2-states-1-4.log)). |
| 2. Connected + strict kill switch | **PASS** | `connect` added `ip daddr 10.99.0.10 udp dport 51820 accept` before creating `encling0`. `dig` UDP/TCP `@10.8.0.1` and `curl -4 https://example.com` (`https_code=200`) succeeded via `encling0`; `curl -6` / `ping -6` failed (`Couldn't connect`); `ens3` captured `0` non-SSH packets and `ens4` showed UDP `51820` only ([stage2-states-1-4.log](file:///home/ashutoshsahoo/Downloads/Encling%20/encling/security/phase-4.4/evidence/stage2-states-1-4.log)). |
| 3. Peer removed on node while kill switch armed | **PASS** (traffic) / **FAIL -> FIXED** (status) | `curl -4`, `dig @10.8.0.1`, `ping 10.8.0.1` timed out; `ens3` captured `0` non-SSH packets; `ens4` captured only WG handshake retries to `51820`. Helper initially reported `"connected"` on stale handshake; fixed in [main.rs](file:///home/ashutoshsahoo/Downloads/Encling%20/encling/apps/desktop/helper/src/main.rs) with `MAX_HANDSHAKE_AGE_SECS = 180` ([stage2-states-1-4.log](file:///home/ashutoshsahoo/Downloads/Encling%20/encling/security/phase-4.4/evidence/stage2-states-1-4.log)). |
| 4. Delete `encling0` while kill switch armed | **PASS** | `status` flipped immediately to `"disconnected"`, `curl -4` and `dig @1.1.1.1` timed out, `ens3`/`ens4` pcaps captured `0` packets, and `connect` restored `reconnected_https=200` with `encling_ks` preserved ([stage2-states-1-4.log](file:///home/ashutoshsahoo/Downloads/Encling%20/encling/security/phase-4.4/evidence/stage2-states-1-4.log)). |
| 5. Stop node `wg-quick@wg0` while connected + KS | **PASS** | `curl -4` and stub/`@10.8.0.1` `dig` timed out; `ens3` captured `0` non-SSH packets; `ens4` showed only WG `51820` retries + ICMP unreachable. Restarting `wg-quick@wg0` and calling `connect` restored `https=200` ([stage2-states-5-7.log](file:///home/ashutoshsahoo/Downloads/Encling%20/encling/security/phase-4.4/evidence/stage2-states-5-7.log)). |
| 6. Stop node `unbound` DNS while connected + KS | **PASS** | `resolvectl flush-caches`; stub DNS `127.0.0.53` returned `SERVFAIL`, `@10.8.0.1` UDP/TCP returned `connection refused`, direct `@10.0.2.3` timed out (`ens3` captured `0` non-SSH packets, proving `systemd-resolved` fallback did not bypass kill switch). Restarting `unbound` restored DNS and `https=200` ([stage2-states-5-7.log](file:///home/ashutoshsahoo/Downloads/Encling%20/encling/security/phase-4.4/evidence/stage2-states-5-7.log)). |
| 7. Restart `encling-helper.service` while KS active | **PASS** | `helper-state.json` preserved endpoint and `killswitch: true`; `table inet encling_ks` remained enforced; `status` returned `connected` and `https=200` ([stage2-states-5-7.log](file:///home/ashutoshsahoo/Downloads/Encling%20/encling/security/phase-4.4/evidence/stage2-states-5-7.log)). |
| 8. Reboot client VM B while strict KS active | **PASS** | `ExecStartPre=/usr/local/bin/encling-helper --recover-firewall` exited `0`; `ssh -p 2222` failed (`BLOCKED_AS_DESIGNED`); `table inet encling_ks` enforced at boot; `curl -4/-6` & `dig` timed out; `ens3` captured `0` non-SSH packets; `status` reported `"disconnected"`; `connect` restored `https=200` without dropping `encling_ks` ([stage2-state8-reboot.log](file:///home/ashutoshsahoo/Downloads/Encling%20/encling/security/phase-4.4/evidence/stage2-state8-reboot.log)). |

---

## Stage 3 — Failure Injection and Recovery

| Failure Scenario | Initial State | Observed Behavior, Leak Check & Recovery | Result | Evidence |
|---|---|---|---|---|
| Helper `kill -9` & restart (F1) | Connected + KS | `encling_ks` stayed enforced in kernel; systemd `Restart=always` respawned `encling-helper` (PID `461` -> `952`), `status` returned `"connected"`, `https=200`. Automatic recovery, `0` leak. | **PASS** | [stage3-failure-injection.log](file:///home/ashutoshsahoo/Downloads/Encling%20/encling/security/phase-4.4/evidence/stage3-failure-injection.log) |
| Endpoint UDP `51820` drop (F2) | Connected + KS | Top-of-chain `nft insert rule` on VM A blocked tunnel (`curl -4` / `dig @10.8.0.1` timed out); `0` outbound packets on `ens3`; only WG `51820` retries on `ens4`. Removing drop recovered automatically (`https=200`). Note handshake freshness fixed via F-03. | **PASS** | [stage3-f2-endpoint-drop.log](file:///home/ashutoshsahoo/Downloads/Encling%20/encling/security/phase-4.4/evidence/stage3-f2-endpoint-drop.log) |
| Uplink `ens4` down -> up (F3) | Connected + KS | `ens4 down` blocked tunnel (`curl -4` timed out); kernel sent only encrypted WG UDP `10.99.0.10:51820` retries via default route `ens3` (`0` cleartext leaks). Bringing `ens4 up` recovered `https=200` automatically. | **PASS** | [stage3-failure-injection.log](file:///home/ashutoshsahoo/Downloads/Encling%20/encling/security/phase-4.4/evidence/stage3-failure-injection.log) |
| Corrupt `helper-state.json` (F4) | Disconnected | Helper logged `state recovery warning (failed closed): corrupt state file`, enforced `table inet encling_ks` with **no** endpoint exception; `curl`, `dig @10.99.0.10`, `ping` all blocked, `0` outbound packets on `ens3`/`ens4`. Required explicit `ks off`/`disconnect` or `connect` to recover. | **PASS** | [stage3-failure-injection.log](file:///home/ashutoshsahoo/Downloads/Encling%20/encling/security/phase-4.4/evidence/stage3-failure-injection.log) |
| Missing `helper-state.json` (F5) | KS armed in kernel -> deleted file | Initially `disconnect` failed to clear orphaned `encling_ks` (**FAIL**, F-04). Fixed Linux `apply_disconnect` to always delete `encling_ks`; re-verified live on VM B (`nft list ruleset` empty after `disconnect`). On clean cold start without file, helper starts open (`killswitch: false`). | **FAIL -> PASS** (re-verified) | [stage3-failure-injection.log](file:///home/ashutoshsahoo/Downloads/Encling%20/encling/security/phase-4.4/evidence/stage3-failure-injection.log), [stage4-api-reconciliation-b.log](file:///home/ashutoshsahoo/Downloads/Encling%20/encling/security/phase-4.4/evidence/stage4-api-reconciliation-b.log) |

---

## Stage 4 — API & Node-Agent Reconciliation

| Check | Result | Method, Observed Output & Evidence |
|---|---|---|
| Node enrollment (`infra/enroll-node.sh`) | **PASS** | `POST /v1/admin/nodes` returned `{"id":"n1","region":"lab-local","enrolled":true}`; `encling-agent` synced within 2s (`healthy: true, seq: 1`) ([stage4-api-reconciliation-a.log](file:///home/ashutoshsahoo/Downloads/Encling%20/encling/security/phase-4.4/evidence/stage4-api-reconciliation-a.log)). |
| PKCE token + device registration + session lease | **PASS** | Seeded user + PKCE `auth_code`; VM B called `POST /v1/auth/token`, `POST /v1/devices` -> `{"id":"dev_kFVffc0ZGKWMAPUZ"}`, `POST /v1/sessions` -> returned only `10.8.0.2/32`, DNS `10.8.0.1`, server key/endpoint. Note: external Google/GitHub OAuth redirect was **NOT RUN** (offline lab). |
| Node-agent peer reconciliation & tunnel traffic | **PASS** | With `wg0` cleared beforehand, `encling-node-agent` programmed `10.8.0.2/32` onto `wg0` within 14s; VM B connected with API payload (`ping 10.8.0.1` `0.852 ms`, `https=200`) and usage synced to `usage_month` (`10168` bytes) ([stage4-api-reconciliation-a.log](file:///home/ashutoshsahoo/Downloads/Encling%20/encling/security/phase-4.4/evidence/stage4-api-reconciliation-a.log)). |
| Agent restart & lost-state `stale_sequence` recovery | **PASS** | Normal restart preserved `next_seq: 5`, `last_acked`, and `wg0` peer. Deleting `agent-state.json` + restarting triggered `stale_sequence` sync recovery cleanly to `seq: 4` -> `next_seq: 5` without double-counting `usage_month` ([stage4-api-reconciliation-a.log](file:///home/ashutoshsahoo/Downloads/Encling%20/encling/security/phase-4.4/evidence/stage4-api-reconciliation-a.log)). |
| Duplicate `seq`, stale `seq`, nonce replay | **PASS** | Direct signed `/v1/agent/sync` tests returned `200 {"applied":false,"reason":"duplicate"}`, `401 Nonce already used`, and `200 {"applied":false,"reason":"stale_sequence"}` with `usage_month` unchanged at `4542984` bytes ([stage4-api-reconciliation-b.log](file:///home/ashutoshsahoo/Downloads/Encling%20/encling/security/phase-4.4/evidence/stage4-api-reconciliation-b.log)). |
| Device revocation (`DELETE /v1/devices/:id`) | **FAIL -> PASS** (fixed) | Unmodified API returned `HTTP 500` (`FOREIGN KEY constraint failed`). Fixed lease deletion order in [devices.ts](file:///home/ashutoshsahoo/Downloads/Encling%20/encling/apps/api/src/routes/devices.ts); re-verified live (`HTTP 200`, `encling-agent` removed peer in 9s, VM B `ping`/`curl` blocked, `POST /v1/sessions` returned `400 Device not found`) ([stage4-api-500-traceback.log](file:///home/ashutoshsahoo/Downloads/Encling%20/encling/security/phase-4.4/evidence/stage4-api-500-traceback.log), [stage4-api-reconciliation-b.log](file:///home/ashutoshsahoo/Downloads/Encling%20/encling/security/phase-4.4/evidence/stage4-api-reconciliation-b.log)). |
| Suspended user enforcement & peer removal | **PASS** | Registered & connected `usr_lab_2`, then suspended via SQL (`UPDATE users SET status = 'suspended'`; no admin suspend HTTP route exists, F-07). Within 14s `wg0` dropped the peer, `ping 10.8.0.1` failed, and `/v1/nodes`, `/v1/sessions`, and `/v1/auth/refresh` all returned `403 account_suspended` ([stage4-api-reconciliation-b.log](file:///home/ashutoshsahoo/Downloads/Encling%20/encling/security/phase-4.4/evidence/stage4-api-reconciliation-b.log)). |

---

## Stage 5 — Final Automated Regressions (Post-Fix)

| Suite | Result | Output |
|---|---|---|
| `npm --prefix apps/api test` | **PASS** (`15/15`, 4 files) | Includes new regression test for active-device revocation with FK enforcement ([stage5-regressions.log](file:///home/ashutoshsahoo/Downloads/Encling%20/encling/security/phase-4.4/evidence/stage5-regressions.log)). |
| `npm --prefix apps/api run typecheck` | **PASS** (`0` errors) | Clean TypeScript verification ([stage5-regressions.log](file:///home/ashutoshsahoo/Downloads/Encling%20/encling/security/phase-4.4/evidence/stage5-regressions.log)). |
| `cargo test --manifest-path apps/node-agent/Cargo.toml` | **PASS** (`6/6`) | All node-agent unit & recovery tests pass ([stage5-regressions.log](file:///home/ashutoshsahoo/Downloads/Encling%20/encling/security/phase-4.4/evidence/stage5-regressions.log)). |
| `cargo test --manifest-path apps/desktop/helper/Cargo.toml` | **PASS** (`11/11`) | Includes stale handshake and missing-state `disconnect` regressions ([stage5-regressions.log](file:///home/ashutoshsahoo/Downloads/Encling%20/encling/security/phase-4.4/evidence/stage5-regressions.log)). |
| `./infra/test-infra-templates.sh` | **PASS** | Validates no cyclic `After=wg-quick@wg0.service` in `provision-node.sh` ([stage5-regressions.log](file:///home/ashutoshsahoo/Downloads/Encling%20/encling/security/phase-4.4/evidence/stage5-regressions.log)). |
| Android & Windows live VPN/helper execution | **NOT RUN** | Out of scope for Linux VM lab (Android emulator / Windows host required before beta). |

---

## Scope Distinction Summary
- **Source-level inspection**: Audited `apps/desktop/helper/src/main.rs`, `apps/api/src/routes/*.ts`, `apps/api/migrations/*.sql`, `apps/node-agent/src/main.rs`, `infra/*`.
- **Automated unit/integration tests**: API (`15/15` + `tsc`), node-agent (`6/6`), helper (`11/11`), infra static suite.
- **Live VM & packet-capture tests**: Executed across two Ubuntu 24.04.5 LTS KVM VMs via VirtIO-serial QGA, real `encling-helper`, real `encling-node-agent`, real `apps/api` SQLite/FK runtime, and `tcpdump` captures across `ens3`, `ens4`, and `encling0`.
- **Tests not performed**: External Google/GitHub OAuth roundtrip (offline lab), Android live `VpnService` tests, Windows live WireGuard + named-pipe + `netsh` firewall tests, multi-hop public IP separation (blocked by shared QEMU slirp NAT).
