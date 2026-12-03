# Recovery Procedures

All commands below correspond to behaviour present in the current source. Where a procedure depends on
a privilege or platform that cannot be exercised here, that is stated.

## 1. Windows — firewall kill switch stuck on

Symptom: after a crash, reboot or interrupted uninstall, traffic is blocked and the UI shows
`connecting`/`error`, or the helper refuses to start a session.

1. Check for a recovery journal: `C:\ProgramData\Encling\firewall-recovery.json`.
2. Run the boot-recovery path manually from an elevated prompt:
   `encling-helper.exe --recover-firewall` (run from the installed helper directory, elevated)
   This restores only the profile values Encling captured, verifies them, and removes the journal.
3. If the journal is corrupt or the restore cannot be verified, the helper leaves it in place by design.
   Do **not** delete it first: capture it, then restore the three profile policies manually
   (Domain/Private/Public) to the operator's intended values with `Set-NetFirewallProfile`, and only then
   remove the journal.
4. Verify: `Get-NetFirewallProfile | Select-Object Name,Enabled,DefaultInboundAction,DefaultOutboundAction`.
5. Confirm no `Encling-*` rules remain: `Get-NetFirewallRule -DisplayName 'Encling*'`.

## 2. Windows — helper service or tunnel unhealthy

1. `Get-Service encling-helper`, `Get-Service 'WireGuardTunnel$encling0'`.
2. Restart: `Restart-Service encling-helper`; the tunnel is started by the helper on connect.
3. If the service is missing: reinstall elevated with `encling-helper.exe --install` from the
   installed helper directory (idempotent); it also re-registers the `EnclingFirewallRecovery` boot task.
4. If the private key/config is missing or the token is corrupt, the helper rotates/refuses rather than
   falling back to weak material; re-provision the device from the app.

## 3. Windows — clean uninstall

1. Disconnect from the app first.
2. Elevated: `encling-helper.exe --uninstall` — stops forwarding, tears down routes/DNS, verifies the
   firewall restore, unregisters the boot task and service, removes owned state, and fails if residual
   Encling paths remain.
3. If it reports residual paths, inspect them under `C:\ProgramData\Encling` before deleting anything.
4. Pre-existing user firewall rules are never removed; do not "clean up" by resetting all profiles.

## 4. Linux node — tunnel or agent down

1. `systemctl status wg-quick@wg0`, `systemctl status encling-agent`.
2. `systemctl restart wg-quick@wg0` — `BindsTo=` restarts `encling-agent` with the interface.
3. If the interface is up but the agent reports unhealthy, check that `wg0` is `UP`; the agent refuses to
   sync health when the interface is down instead of reporting a false healthy state.
4. Firewall/DNS: `nft -f /etc/nftables.conf` (or the installed Encling ruleset), `systemctl restart unbound`.
5. Verify no leak path: `ip -6 route`, `nft list ruleset`, `resolvectl status wg0`.

## 5. Linux node — provisioning retry

`provision-node.sh` is idempotent: re-running re-enables the agent unit and rewrites templates. Inspect
`/etc/wireguard/wg0.conf` for duplicate peers before re-running if a previous run was interrupted.

## 6. Android — stale or false connection state

1. In the app, disconnect; if it reports recovery-required, force-stop the app and reopen — restore now
   clears any expired/malformed lease instead of restoring `Connected`.
2. If the tunnel is up with no valid lease, the client tears the backend down on next start.
3. If the device was revoked or the account suspended, the API rejects session creation/refresh; sign out
   and sign in again after the operator reinstates the account.
4. Diagnostics: `adb logcat -s Encling` (app logs contain no keys/tokens). No secret material is logged.

## 7. API — migration or reconciliation recovery

1. Migrations are additive and applied in order `0001`–`0005`; D1 local: 
   `npx wrangler d1 migrations apply encling --local`.
2. If a deploy fails mid-migration, the schema is forward-recoverable by re-running migrations; there is
   no destructive rollback. Take a D1 export before any production migration.
3. If an admin is locked out: use another active admin to reinstate the suspended row. The configured
   `ENROLL_ADMIN_TOKEN` bootstrap credential stays valid until it is rotated or removed, so rotate it after
   provisioning named admins. There is no default credential and no password-reset endpoint.
4. Audit rows are written in the same batch as the state change; if a mutation succeeded, its audit row
   exists. If a batch failed, the state is unchanged — retry the operation.
5. Node health: an unhealthy node is excluded from new sessions; re-register or fix the agent key, then
   confirm `GET /v1/nodes` health before re-enabling.

## 8. Client identity / key loss

Device private keys are never recoverable from the server. If a client key is lost or invalidated
(Keystore invalidation, device wipe, corrupt token), register the device again; the old device record
should be revoked by the operator to free quota and drop the peer on the next node sync.

## 9. Escalation evidence to collect

`Get-NetFirewallProfile` output, `firewall-recovery.json` (sanitized), helper logs, `journalctl -u
encling-agent`, `wg show`, `nft list ruleset`, `resolvectl status`, API request id/correlation id, and the
client state string. Never include private keys, tokens or session cookies.
