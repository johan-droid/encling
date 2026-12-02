# Encling Phase 4.4 — Findings Register

## F-01 (High / Fixed): `DELETE /v1/devices/:id` Crashed with HTTP 500 Foreign Key Constraint Failure
- **Component**: [devices.ts](file:///home/ashutoshsahoo/Downloads/Encling%20/encling/apps/api/src/routes/devices.ts) (`DELETE /:id`), schema in [0001_init.sql](file:///home/ashutoshsahoo/Downloads/Encling%20/encling/apps/api/migrations/0001_init.sql)
- **Severity**: High (prevents revoking any device that has an active or expired WireGuard lease)
- **Reproducibility**: 100% reproducible whenever `PRAGMA foreign_keys = ON` (Cloudflare D1 / SQLite) and the target device has a row in `leases`.
- **Observed Failure**: Calling `DELETE /v1/devices/dev_kFVffc0ZGKWMAPUZ` returned `HTTP 500 Internal Server Error` (`ERR_SQLITE_ERROR: FOREIGN KEY constraint failed`, [stage4-api-reconciliation-a.log](file:///home/ashutoshsahoo/Downloads/Encling%20/encling/security/phase-4.4/evidence/stage4-api-reconciliation-a.log), [stage4-api-500-traceback.log](file:///home/ashutoshsahoo/Downloads/Encling%20/encling/security/phase-4.4/evidence/stage4-api-500-traceback.log)).
- **Root Cause**: `DELETE FROM devices` ran before `DELETE FROM leases`, violating `leases.device_id REFERENCES devices(id)` without `ON DELETE CASCADE`.
- **Remediation**: Reordered [devices.ts](file:///home/ashutoshsahoo/Downloads/Encling%20/encling/apps/api/src/routes/devices.ts#L57-L82) to verify ownership, delete `leases WHERE device_id = ?1`, and then delete from `devices`. Added regression test in [remediation.test.ts](file:///home/ashutoshsahoo/Downloads/Encling%20/encling/apps/api/test/remediation.test.ts#L317-L390) and re-verified live (`HTTP 200`, peer removed from `wg0` in 9s).

## F-02 (High / Fixed): Systemd Ordering Cycle Prevented `wg-quick@wg0` and `encling-agent` From Starting at Boot
- **Component**: [provision-node.sh](file:///home/ashutoshsahoo/Downloads/Encling%20/encling/infra/provision-node.sh), [test-infra-templates.sh](file:///home/ashutoshsahoo/Downloads/Encling%20/encling/infra/test-infra-templates.sh)
- **Severity**: High (node reboots with `wg0` and `encling-agent.service` both dead/inactive)
- **Reproducibility**: 100% reproducible on Ubuntu 24.04 VM A reboot.
- **Observed Failure**: Journal logged `unbound.service: Found ordering cycle on wg-quick@wg0.service/start` and `Job wg-quick@wg0.service/start deleted to break ordering cycle`; both `wg-quick@wg0` and `encling-agent.service` remained `inactive` after boot ([stage2-vm-a-systemd-cycle.log](file:///home/ashutoshsahoo/Downloads/Encling%20/encling/security/phase-4.4/evidence/stage2-vm-a-systemd-cycle.log)).
- **Root Cause**: `unbound.service` defines `Before=nss-lookup.target` and `wg-quick@.service` defines `After=network-online.target nss-lookup.target`, while `provision-node.sh` added `After=wg-quick@wg0.service` to `/etc/systemd/system/unbound.service.d/encling.conf` even though [unbound.conf](file:///home/ashutoshsahoo/Downloads/Encling%20/encling/infra/unbound.conf) already configures `ip-freebind: yes`.
- **Remediation**: Removed creation of `unbound.service.d/encling.conf` (and deleted any stale drop-in) in [provision-node.sh](file:///home/ashutoshsahoo/Downloads/Encling%20/encling/infra/provision-node.sh#L77-L84), added a check in [test-infra-templates.sh](file:///home/ashutoshsahoo/Downloads/Encling%20/encling/infra/test-infra-templates.sh#L39-L43), and verified clean VM A reboot with all 4 services `active`.

## F-03 (Medium / Fixed): Stale WireGuard Handshake Reported as `"connected"` Indefinitely
- **Component**: [main.rs](file:///home/ashutoshsahoo/Downloads/Encling%20/encling/apps/desktop/helper/src/main.rs#L340-L379) (`parse_wg_status_dump`)
- **Severity**: Medium (false `"connected"` status after server peer removal or dead endpoint once handshake ages out)
- **Observed Behavior**: After removing the peer on VM A (Stage 2 State 3), stopping VM A `wg-quick@wg0` (State 5), or blocking UDP `51820` on VM A (Stage 3 F2), `encling-helper` `status` continued reporting `"state": "connected"` whenever `last_handshake > 0` because no handshake age limit existed ([stage2-states-1-4.log](file:///home/ashutoshsahoo/Downloads/Encling%20/encling/security/phase-4.4/evidence/stage2-states-1-4.log)).
- **Remediation**: Added `MAX_HANDSHAKE_AGE_SECS = 180` freshness validation in `parse_wg_status_dump` so handshakes older than 180s report `"connecting"` rather than `"connected"`, with regression unit test coverage in [main.rs](file:///home/ashutoshsahoo/Downloads/Encling%20/encling/apps/desktop/helper/src/main.rs#L1528-L1546).
- **Residual Limitation**: Within the 0–180s WireGuard session window before rekey timeout, `wg show` still has a recent `last_handshake` even if the peer disappears mid-window unless active keepalive/probe failure detection is added.

## F-04 (Medium / Fixed): Missing `helper-state.json` on Helper Restart Stranded `table inet encling_ks` on `disconnect`
- **Component**: [main.rs](file:///home/ashutoshsahoo/Downloads/Encling%20/encling/apps/desktop/helper/src/main.rs#L640-L654) (`apply_disconnect`)
- **Severity**: Medium (operator/UI `disconnect` returned `ok: true` while leaving strict `policy drop` active in nftables)
- **Observed Failure**: In Stage 3 F5a ([stage3-failure-injection.log](file:///home/ashutoshsahoo/Downloads/Encling%20/encling/security/phase-4.4/evidence/stage3-failure-injection.log)), deleting `/var/lib/encling/helper-state.json` and restarting `encling-helper` reset in-memory `state.killswitch` to `false`; calling `disconnect` returned `ok: true` without deleting `table inet encling_ks`.
- **Remediation**: Changed Linux `apply_disconnect` to invoke `remove_killswitch_rules_linux` unconditionally (idempotent atomic delete), added unit test `regression_missing_state_disconnect_clears_orphaned_killswitch`, and re-verified live on VM B ([stage4-api-reconciliation-b.log](file:///home/ashutoshsahoo/Downloads/Encling%20/encling/security/phase-4.4/evidence/stage4-api-reconciliation-b.log)).
- **Residual Limitation**: If `helper-state.json` is deleted before reboot (when nftables rules are not yet loaded), `recover_persisted_state` still treats a missing state file as first-boot cleanly disconnected (`killswitch: false`).

## F-05 (Low / Fixed): `verify-node.sh` Hit SIGPIPE Exit 141 Under `set -euo pipefail`
- **Component**: [verify-node.sh](file:///home/ashutoshsahoo/Downloads/Encling%20/encling/infra/verify-node.sh#L14-L24)
- **Root Cause & Fix**: `nft list table inet encling | grep -q` and `ss -ulnp | grep -q` closed pipes early on match, triggering exit `141` under `pipefail`. Buffered command output into variables before grepping via here-strings (`<<<`).

## F-06 (Low / Open): Restarting `wg-quick@wg0` Does Not Restart `encling-agent.service`
- **Component**: [encling-agent.service](file:///home/ashutoshsahoo/Downloads/Encling%20/encling/infra/encling-agent.service)
- **Observed Behavior**: Because `encling-agent.service` specifies `Requires=wg-quick@wg0.service`, stopping `wg-quick@wg0` stops `encling-agent.service`, and later starting `wg-quick@wg0` leaves `encling-agent.service` inactive until explicitly started.

## F-07 (Low / Open): Missing Control-Plane HTTP Endpoints for Complete User/Device Lifecycle
- **Component**: [admin.ts](file:///home/ashutoshsahoo/Downloads/Encling%20/encling/apps/api/src/routes/admin.ts), [devices.ts](file:///home/ashutoshsahoo/Downloads/Encling%20/encling/apps/api/src/routes/devices.ts)
- **Observed Gap**: There is no `/v1/admin/users/:id/suspend` endpoint to suspend/unsuspend users (Stage 4 used direct DB update `UPDATE users SET status = 'suspended'`), and no `GET /v1/devices` list endpoint. Minimal change when needed: add bearer-protected `POST /v1/admin/users/:id/status` in `admin.ts` (`{ status: "active" | "suspended" }`).

## F-08 (Low / Open): `apps/desktop/helper/Cargo.lock` v4 Rejected by Ubuntu 24.04 Packaged `cargo 1.75.0`
- **Component**: [Cargo.lock](file:///home/ashutoshsahoo/Downloads/Encling%20/encling/apps/desktop/helper/Cargo.lock)
- **Observed Behavior**: Building natively on stock Ubuntu 24.04 (`cargo 1.75.0`) requires removing or regenerating `Cargo.lock` (left unmodified in repo).
