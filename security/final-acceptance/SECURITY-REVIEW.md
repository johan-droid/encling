# Final Security Review

Scope: API, D1 schema/migrations, node agent, Linux/Windows helpers, Tauri desktop app and UI, Android
app, provisioning scripts, CI. Method: review of every security-relevant path against current source,
followed by targeted tests. Severity is retained from the original findings; none was lowered to pass.

## 1. Trust boundaries

| Boundary | Crossing | Control |
|---|---|---|
| Control-plane API ↔ clients | HTTPS + EdDSA access tokens + refresh families | token signature/expiry, suspension checks on every protected route, PKCE for OAuth |
| API ↔ node agent | HMAC-signed sync bodies + per-node `agent_key` | `sha256Hex` body hash, key rotation, old key rejected, unhealthy nodes excluded |
| Desktop UI ↔ helper | Windows named pipe / Unix socket | OS ACL, pipe SDACL (SYSTEM/Administrators/owner), client SID check, bearer token, strict JSON schema, 64 KiB cap, 10 s deadline |
| Helper ↔ OS | Privileged service (admin) | service identity, protected DACLs on key/token/state, journaled firewall transaction, fail-closed restore |
| Android app ↔ OS | `VpnService` / Keystore | `BIND_VPN_SERVICE`, non-exported, `allowBackup=false`, encrypted store, lease expiry |
| Operator ↔ node | SSH + systemd + nftables/Unbound | provisioning script, unit hardening, fail-closed firewall recovery |

## 2. Adversarial checks and results

| # | Attack | Expected | Result |
|---|---|---|---|
| S1 | Standard local user reads key/token/config on Windows | Denied by DACL | Source + SDDL policy tests PASS; runtime BLOCKED (`w7`/`w6` Windows tests) |
| S2 | Another user connects to `\\.\pipe\encling` and issues `disconnect`/`set_killswitch` | Rejected by SID check + token | Policy tests PASS; runtime BLOCKED |
| S3 | Malicious UI sends unknown command / extra fields / 1 MiB frame | Rejected before reaching helper | PASS (`w12_ipc_rejects_oversized_malformed_unknown_and_extra_fields`, 3 Tauri tests) |
| S4 | Pipe server requests impersonation of the client | Server cannot elevate to client identity | `SECURITY_IDENTIFICATION` set at `CreateFileW`; runtime BLOCKED |
| S5 | Helper killed mid-session → firewall left blocking or open | Boot recovery re-arms fail-closed policy; journal retained if unverifiable | Policy tests PASS; reboot runtime BLOCKED |
| S6 | Corrupted/truncated recovery journal | Nothing applied; journal kept; operator action required | PASS (`w4_corrupt_journal_fails_closed_without_touching_policy`, policy round-trip test) |
| S7 | Partial firewall application (one profile fails) | Rollback of already-applied profiles, journal dropped only on success | PASS (`w4_partial_rule_failure_rolls_back_profiles_and_drops_journal`) |
| S8 | Pre-existing user firewall rules | Never deleted or overwritten | PASS (`w4_…keep_foreign_rules`, `w11_uninstall_removes_only_encling_owned_state`) |
| S9 | IPv6 traffic bypasses IPv4-only tunnel (Windows) | Explicit IPv6 egress block | Policy test PASS; runtime BLOCKED |
| S10 | Weak/absent admin credential | No default admin; ≥32-char bootstrap token; hashed storage | PASS (`audit.test.ts`, `infra.test.ts`) |
| S11 | Audit laundering (act as another admin) | Actor derived from authenticated admin id, not caller-supplied | PASS (two-admin attribution test) |
| S12 | State change succeeds, audit write fails | Whole transaction rolls back | PASS (trigger-forced failure test) |
| S13 | Suspended user keeps using a live token / refresh | Blocked on protected routes and refresh; token family revoked | PASS (2 remediation tests) |
| S14 | Concurrent IP allocation for one device | Single allocation, no 5xx | PASS (concurrency test) |
| S15 | Duplicate/replayed usage events, stale sequence | Idempotent, no double count, over-quota revoke in same sync | PASS (2 tests) |
| S16 | Android restores an expired/stale session | Never `Connected`; lease cleared; backend torn down | JVM tests written; runtime BLOCKED |
| S17 | Android redirect interception (custom scheme) | Exact scheme+host allow-list | JVM tests written; runtime BLOCKED |
| S18 | Secrets in logs/errors/audit rows | No key/token material | PASS (`w7_error_and_log_args_never_contain_keys_or_tokens`, API sanitization tests, tracked secret scan) |
| S19 | Malformed/oversized API input, SSRF via node URL | Validation and allow-lists | PASS (route validation tests); no outbound fetch from user input |
| S20 | Supply-chain vulnerable dependency | No high/critical advisories | `npm audit --omit=dev --audit-level=high` PASS; `cargo audit` job added but not executed |

## 3. Confirmed issues without a runtime proof

These are fixed in source and covered by tests but still lack platform-runtime evidence; they therefore
remain open **for acceptance**, not for implementation:

| ID | Severity | Remaining proof needed |
|---|---|---|
| W4/W7/W11 | High | Windows: real ACL inspection, real `netsh` apply/restore, reboot, uninstall residue |
| W6 | Medium-High | Windows: real pipe connect as a second user, SID rejection |
| W5 | High | Windows: `BCryptGenRandom` behaviour on the target OS build |
| W10 | Medium | Windows: watchdog reaction to a killed tunnel process, sleep/resume |
| UR-07/F-10 | High | Android: `VpnService` restore after process death/reboot, watchdog disconnect, teardown failure |
| UR-05 | High | Android: real Keystore invalidation, reconnect race, revocation reconciliation |

## 4. Explicit non-claims

- No anonymity guarantee. The operator sees client IPs and metadata; the API sees account/device metadata.
- No protection against a local administrator on Windows: an admin can stop the service, alter ACLs or
  edit firewall policy. The design protects against unprivileged users and crash/partial-failure states.
- No hardware attestation, no reproducible-build attestation, no third-party penetration test.
- IPv6 tunnelling is unsupported and must not be described as dual-stack.
- Android has no in-app kill switch; it depends on the OS always-on/lockdown setting.

## 5. Verification-integrity statement

No finding was deleted, downgraded, mocked away, or marked PASS without executed evidence. The local
secret scan covers tracked files only and is not a substitute for history scanning (gitleaks runs on CI).
