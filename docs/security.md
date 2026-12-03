# Encling Security Controls & Limitations

| Threat | Mitigation |
|---|---|
| Stolen refresh token | Hashed in D1, rotated on every use, reuse revokes entire `family` |
| Fake node | Ed25519 signed `POST /v1/agent/sync`, ±60s timestamp window, `agent_nonces` table |
| Leaked database | Only hashed refresh tokens & WireGuard public keys stored; zero private keys |
| DNS or IPv6 leak (Linux) | `encling0` captures `0.0.0.0/0` & `::/0`; `systemd-resolved` routes `~.` to `10.8.0.1`; IPv6 `blackhole` route in table `51820`; node `nftables` drops `wg0` IPv6 forward |
| Kill switch (Linux) | `encling-helper` enforces atomic `table inet encling_ks` (`policy drop`, allowing `lo`, `encling0`, and active WireGuard endpoint UDP only); boot recovery via `--recover-firewall` `Before=network-pre.target`; corrupt `helper-state.json` fails closed |
| Stale tunnel liveness | `encling-helper` enforces 180s WireGuard handshake freshness plus an active TCP/53 reachability probe (`reachable`) to the configured VPN DNS resolver |
| Exit IP abuse | Invite-only beta, 20 GB/month quota, TCP port 25 blocked, client-to-client forwarding dropped |
| Desktop privilege escalation | Unprivileged Tauri UI communicates via length-prefixed JSON with `0640` runtime token + `SO_PEERCRED` UID checks (Linux); helper rejects `PostUp`/`PreUp` and never invokes a shell |

## Current Security Limitations
- **Windows firewall/service path**: Audited with compile-time `Win32_System_IO` fixes, but tunnel service naming (`W3`), non-destructive firewall rule restoration (`W4`), `ProgramData` ACLs (`W7`), and runtime tests remain unverified on Windows hardware.
- **Android hardware validation**: Source fixes applied for reconnect races, lease expiry, unexpected teardown, Keystore locking, and multi-DNS parsing, but physical-device `VpnService` / lockdown testing has not yet been executed.
- **OAuth external provider roundtrip**: PKCE and token issuance/refresh are tested locally; live Google/GitHub OAuth redirects require operator OAuth credentials.
