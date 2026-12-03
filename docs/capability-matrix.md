# Encling Capability Matrix (authoritative)

Branch `release/rc-final-acceptance`, base `main` @ `6b8a0f4ee7956e7e0e62b064b35be4cdde61ff0e`.

Status vocabulary — a capability is only **VERIFIED** when it has been executed and observed on that
platform. **IMPLEMENTED** means source + automated tests exist but the platform runtime was not available
to this host. Nothing below is advertised as supported merely because an endpoint or UI control exists.

| Capability | Linux node | Linux helper | Windows helper + app | Android | API |
|---|---|---|---|---|---|
| WireGuard tunnel establishment | VERIFIED (QEMU lab, earlier evidence) | VERIFIED (helper tests + live lab) | IMPLEMENTED (`windows_os.exe` installs/starts `WireGuardTunnel$encling0`; Windows runtime BLOCKED) | IMPLEMENTED (`com.wireguard.android:tunnel`; device run BLOCKED) | n/a |
| Truthful connected state (fresh handshake + probe) | VERIFIED | VERIFIED (33 helper tests) | IMPLEMENTED (`reported_state()` + UI `reachable === true`; runtime BLOCKED) | IMPLEMENTED (`SessionRecovery`; device run BLOCKED) | n/a |
| Kill switch / fail-closed firewall | VERIFIED (nftables, live lab) | VERIFIED (Linux path) | IMPLEMENTED (snapshot/journal/restore/rollback + 8 Windows runtime tests; runtime BLOCKED) | NOT SUPPORTED (Android uses `VpnService` + always-on; no in-app firewall) | n/a |
| DNS leak prevention | VERIFIED (Unbound on node, resolver pinned on client) | VERIFIED | IMPLEMENTED (per-family DNS commands; runtime BLOCKED) | IMPLEMENTED (per-family DNS in tunnel config; device run BLOCKED) | n/a |
| IPv6 handling | VERIFIED (node policy) | VERIFIED | IMPLEMENTED — IPv6 tunnelling unsupported, egress explicitly blocked | IMPLEMENTED (`::/0` captured, derived address) | n/a |
| Boot/reboot recovery | VERIFIED (systemd units) | VERIFIED | IMPLEMENTED (`EnclingFirewallRecovery` boot task; reboot test BLOCKED) | IMPLEMENTED (boot receiver + lease restore policy; reboot test BLOCKED) | n/a |
| Device registration / revocation | n/a | n/a | IMPLEMENTED (API + helper teardown; runtime BLOCKED) | IMPLEMENTED (registration, revocation reconciliation; device run BLOCKED) | VERIFIED (24 API tests, incl. revocation + suspension) |
| Session lease expiry | n/a | n/a | IMPLEMENTED (token + probe) | IMPLEMENTED (13 lease tests; device run BLOCKED) | VERIFIED (token expiry tests) |
| Administrator identity + audit attribution | n/a | n/a | n/a | n/a | VERIFIED (9 audit tests, atomic batch) |
| Node enrollment / health / IPAM | VERIFIED (agent sync, 7 agent tests) | n/a | n/a | n/a | VERIFIED (24 tests incl. IPAM exhaustion, stale sequence, health exclusion) |
| Account suspension enforcement | n/a | n/a | IMPLEMENTED | IMPLEMENTED | VERIFIED (token/refresh blocked, tests) |
| Quota enforcement | n/a | n/a | n/a | n/a | VERIFIED (duplicate usage, over-quota revoke tests) |
| Uninstall / state restoration | VERIFIED (idempotent provisioning script) | VERIFIED | IMPLEMENTED (residual-path verification; runtime BLOCKED) | NOT APPLICABLE (OS uninstall removes app data) | n/a |
| IPv6 dual-stack tunnelling | NOT IMPLEMENTED | NOT IMPLEMENTED | NOT IMPLEMENTED (declared unsupported, egress blocked) | NOT IMPLEMENTED | NOT IMPLEMENTED |
| Split tunnelling | NOT IMPLEMENTED | NOT IMPLEMENTED | NOT IMPLEMENTED | NOT IMPLEMENTED | n/a |
| Multi-hop / relay chains | NOT IMPLEMENTED | NOT IMPLEMENTED | NOT IMPLEMENTED | NOT IMPLEMENTED | NOT IMPLEMENTED |
| Billing / public signup | NOT APPLICABLE — self-hosted, invitation-only by design | | | | |
| Hosted free VPN service | NOT APPLICABLE — explicitly out of scope | | | | |

## Cross-platform contract checks

| Contract | Status | Evidence |
|---|---|---|
| Connection states agree (`disconnected`, `connecting`, `connected`, `error`) | PASS for Linux/Windows helper, PASS for Android policy | helper `reported_state`, Tauri `ipc_schema`, Android `SessionRecovery` tests |
| `reachable`/handshake semantics identical on every client | PASS (source) | helper policy + UI + Android lease tests |
| Device identity and revocation semantics | PASS (API tests); client runtime BLOCKED | `remediation.test.ts`, `audit.test.ts` |
| Node config (`AllowedIPs`, DNS, endpoint) consistent | PASS (node agent + clients) | agent tests, `TunnelConfigAndHandshakeTest` |
| Error semantics do not leak secrets | PASS | `w7_error_and_log_args_never_contain_keys_or_tokens`, audit tests |

## Dead code / duplicates observed

- `apps/desktop/helper/src/main.rs` retains the Linux helper alongside the Windows executor; both share
  `windows_policy` decision helpers. No duplicate firewall implementation remains.
- `docs/privacy.md` describes the self-hosted trust model and does not promise anonymity; consistent with
  the implementation.
- No placeholder or `TODO` remains in security-critical paths (checked with `git grep -n "TODO\|FIXME"` over
  `apps/*/src`, see `security/final-acceptance/evidence/todo-scan.log`).
