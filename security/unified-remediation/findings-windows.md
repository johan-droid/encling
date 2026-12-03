# Workstream G — Windows Client Audit (apps/desktop)

**Audit date:** 2026 (session snapshot) · **Baseline commit:** `0af6561` (`main`) · **Owner:** WS G (Windows client)
**Scope:** `apps/desktop/src-tauri/**` (owned, editable), `apps/desktop/src/*` (UI), `.github/workflows/desktop.yml`, and **read-only** review of `apps/desktop/helper/src/main.rs` (actively edited by another workstream during this audit — line numbers below refer to the working tree as of this snapshot; the helper is being concurrently modified, e.g. a new `reachable` field).
**No files under `security/phase-*` were touched. No secrets are reproduced in this report.**

---

## 1. Confirmed defects (summary)

| ID | Severity | Location | Root cause (one line) |
|----|----------|----------|----------------------|
| W1 | **High** | `apps/desktop/helper/Cargo.toml` (+ `helper/src/main.rs:1193-1195`) | `windows-sys` 0.59 features missing `Win32_System_IO` → helper's entire `cfg(windows)` code fails to compile (E0432) and CI never builds the helper on Windows |
| W2 | **High** | `apps/desktop/src-tauri/Cargo.toml` (+ `src-tauri/src/main.rs:107-109`) | Same missing feature → the Tauri Windows pipe client fails to compile; `desktop-build` on `windows-latest` must be failing — **FIXED by WS G** |
| W3 | **High** | `helper/src/main.rs:560,563,571,579,596,606,645,894` | Tunnel conf file is named `encling0-<pid>-<nanos>.conf`, so the installed WireGuard interface/service is **not** `encling0`; every `netsh`/`wg`/uninstall reference to `encling0` fails |
| W4 | **High** | `helper/src/main.rs:701-723, 744-748, 840-868` | Profile-level firewall-policy snapshot/restore overwrites concurrent user/GPO policy changes and falls back to a **weakening** `blockinbound,allowoutbound` when the snapshot fails to parse (incl. localized `netsh` output) |
| W5 | **High** | `helper/src/main.rs:1133-1177` | Windows auth-token fallback is derived from `SystemTime` nanos ^ pid (~64 bits, time-anchored), not a CSPRNG → guessable token |
| W6 | **Medium-High** | `helper/src/main.rs:1221` | Pipe SDDL grants all Authenticated Users read/write; single pipe instance allows a low-priv user to occupy the pipe (DoS) and attempt token guessing; no client-identity check |
| W7 | **High** | `helper/src/main.rs:239-271, 560, 1175, 156` | WireGuard **private key** (tunnel conf), auth token, and state file are written under `C:\ProgramData\Encling` with inherited (Users-readable) ACLs on Windows; `mode(0o600)`/`0o640` are `#[cfg(unix)]` only |
| W8 | **High** | `helper/src/main.rs:553-601, 273` | Temp conf is deleted while the installed `WireGuardTunnel$…` auto-start service still references that path → tunnel cannot survive service restart/reboot (crash recovery broken); conversely reboot persistence is unmanaged and `--recover-firewall` is only wired into the Linux systemd unit |
| W9 | **Medium** | `helper/src/main.rs:577-598, 807-818, 525-551` | IPv4-only DNS config (IPv6 DNS leak risk); kill-switch allow rule covers only the IPv4 tunnel IP, so with the kill switch armed all tunnel **IPv6** traffic is blocked |
| W10 | **Medium** | `helper/src/main.rs` (no watchdog code exists) | If the tunnel service dies while the kill switch is off, traffic silently leaks; no WFP watch, no re-arm, no DHCP exception when the kill switch is armed |
| W11 | **Medium** | repo-wide (no Windows install/uninstall path exists) | No installer/bundle config, no helper service, no uninstaller: uninstall leaves an auto-start VPN tunnel service, firewall rules, and `ProgramData\Encling` secrets behind; device revocation never removes local key material (`src/app.js:76-91`) |
| W12 | **Low** | `src-tauri/src/main.rs:107-130, 261-262`; `src/app.js` | `CreateFileW` without `SECURITY_SQOS_PRESENT` (server can set impersonation level at will); loopback OAuth port re-bind TOCTOU; access/refresh tokens in WebView `localStorage`; no CSP meta tag |

Details in §3. Everything above is **confirmed by source reading and/or compilation evidence**; no runtime Windows execution was possible (see §5 BLOCKED).

---

## 2. CI analysis (Task 3): does Windows CI actually compile the Windows code?

**No — not for the helper, and for the Tauri app it was failing.**

- `.github/workflows/desktop.yml` job `helper-test` runs **only on `ubuntu-latest`**. The helper contains substantial `cfg(windows)` code (`PIPE_NAME`/`TOKEN_PATH`/`STATE_PATH` constants, `apply_connect_windows` (553), `parse_netsh_policies` (701), `apply_killswitch_rules_windows` (738), `remove_killshift_rules_windows`→`remove_killswitch_rules_windows` (840), `run_windows_pipe_server` (1208), the `cfg(windows)` branch of `main()` (1356-1362), and the `cfg(not(unix))` token generation (1150-1177)). **None of it is ever compiled or tested in CI.** That is exactly why W1/W3-W8 were never caught.
- `desktop-build` does include `windows-latest`, but only runs `cargo check` on `src-tauri` — no `cargo test`, no helper, no `tauri build`. Even that check was failing: `cargo tree -i windows-sys@0.59.0 --target x86_64-pc-windows-gnu` shows `encling-desktop` is the **only** dependent of `windows-sys 0.59.0` in the Windows target graph, so no feature-unification from another crate can rescue the missing feature (W2) → E0432 on every `windows-latest` run.
- The Windows-only test that does exist (`regression_windows_config_and_firewall_policy_restoration`, `helper/src/main.rs` tests module) runs on Linux because the netsh helper functions are not `cfg`-gated — it validates argument strings only, not Windows behavior.

**Recommended (owned by the helper workstream / WS K — WS G has no edit rights to `desktop.yml`):**

```yaml
  helper-test:
    strategy:
      matrix:
        os: [ubuntu-latest, windows-latest]
    runs-on: ${{ matrix.os }}
    defaults: { run: { working-directory: apps/desktop/helper } }
    steps:
      - uses: actions/checkout@v4
      - uses: dtolnay/rust-toolchain@stable
      - run: cargo test
      - run: cargo build --release
```

plus `cargo test` for `src-tauri` on both matrix OSes.

---

## 3. Defect details

### W1 (High) — helper Windows code does not compile; missing `Win32_System_IO`
`cargo check --target x86_64-pc-windows-gnu` in `apps/desktop/helper` (reproduced twice, incl. against the other workstream's updated working tree):

```
error[E0432]: unresolved imports `windows_sys::Win32::Storage::FileSystem::ReadFile`,
              `windows_sys::Win32::Storage::FileSystem::WriteFile`   (src/main.rs:1193)
error[E0432]: unresolved import `windows_sys::Win32::System::Pipes::ConnectNamedPipe`
```

Root cause: in `windows-sys 0.59.0`, `ReadFile`/`WriteFile`/`ConnectNamedPipe` signatures reference `System::IO::OVERLAPPED`, so they are gated behind the **`Win32_System_IO`** feature, which is absent from `helper/Cargo.toml` `[target.'cfg(windows)'.dependencies]`. `cargo test` passes on Linux because these functions are never instantiated there. **Never caught because CI never builds the helper on Windows (§2).**
**Required fix (helper workstream — read-only for WS G):** add `"Win32_System_IO"` to the `windows-sys` features. Verified sufficient by WS G in a scratch crate replicating the exact import surface (`/tmp/ws-test`): fails without the feature, compiles clean with it.
*Note:* at the audit snapshot the helper additionally fails on Linux with E0063 (missing `reachable` field in `HelperReply` initializers) — that is the other workstream's in-flight edit, not counted as a WS G finding.

### W2 (High) — **FIXED by WS G** — same defect in `src-tauri`
`src-tauri/src/main.rs:107-109` imports `ReadFile`/`WriteFile` under `cfg(windows)`; `src-tauri/Cargo.toml` declared only `Win32_Foundation` + `Win32_Storage_FileSystem`. Since `encling-desktop` is the sole dependent of `windows-sys 0.59.0` in the Windows graph, `desktop-build` on `windows-latest` fails with the identical E0432.
**Fix applied:** added `"Win32_System_IO"` (+ explanatory comment) to `src-tauri/Cargo.toml`; regression test `windows_compile_guard::windows_sys_feature_win32_system_io_is_declared` added to `src-tauri/src/main.rs` (asserts the feature is present; passes: `1 passed; 0 failed`). Full Windows-target compile of the Tauri crate from Linux is not possible (tauri-winres requires `x86_64-w64-mingw32-windres`, see §4); coverage therefore comes from the identical-import-surface scratch-crate proof + the CI `windows-latest` job, which should now pass.

### W3 (High) — WireGuard tunnel interface/service name mismatch (helper, Windows)
`apply_connect_windows` writes the conf via `TempSecretFile::create_in(key_dir, WG_IFACE, "conf", …)` → file `encling0-<pid>-<nanos>.conf` (lines 239-260, 560). `wireguard.exe /installtunnelservice <path>` names the tunnel service **and** the interface after the file basename (sanitized), i.e. `WireGuardTunnel$encling0-1234-…` / interface `encling0-1234-…` — **never** `encling0`. Consequences, all in the same code path:
- `netsh interface ipv4 set dnsservers name=encling0 …` (579) fails → **DNS is never configured** (DNS leak);
- `netsh interface ipv6 set interface encling0 routerdiscovery=disabled` (596) fails;
- `wg show encling0 dump` (894) fails → `query_real_status` always reports **"disconnected"** while the tunnel is actually up;
- `/uninstalltunnelservice encling0` (563, 606, 645) removes nothing → **orphaned auto-start tunnel services accumulate** (a "disconnected" user keeps tunneling — fails open in the worst direction for privacy).
**Required fix:** write the conf as `<key_dir>\encling0.conf` (dedicated per-install dir) or capture the installed tunnel name and use it consistently for netsh/wg/uninstall. Add a regression test asserting the install and uninstall use the same tunnel name.

### W4 (High) — firewall restoration can overwrite pre-existing user/corporate rules (Task 2 focus — **suspect confirmed**)
`apply_killswitch_rules_windows` snapshots each profile's `firewallpolicy` default action (744-748); `remove_killswitch_rules_windows` writes the snapshot back per profile (846-868). Four confirmed problems:
1. **Stale-overwrite:** any change made *during* the session — user toggling the firewall, or a **GPO/Intune refresh** tightening `blockinbound,blockoutbound` — is silently reverted to the pre-session values on disconnect/kill-switch-off. Profile-level snapshotting cannot detect the change.
2. **Fail-open fallback:** if the snapshot was never captured (e.g. `netsh advfirewall show allprofiles` failed), removal sets **all** profiles to `blockinbound,allowoutbound` (865-868) — this *loosens* a corporate `blockoutbound` posture.
3. **Locale fragility:** `parse_netsh_policies` (701-723) matches literal English headers ("Domain Profile Settings"…); on localized Windows (de/fr/ja/…) the parse returns `None` → fallback in (2) applies. It also returns `None` wholesale when *any* profile reports `NotConfigured` (no comma → skipped), and restoring the literal string `notconfigured` would be rejected by `netsh` anyway.
4. **Partial restore:** each per-profile `netsh set … firewallpolicy` uses `?` (846-868); if the domainprofile restore fails, private/public restores are skipped.
Note the snapshot/restore only touches profile *default actions*, not per-rule firewall rules — user rules are not deleted (good), but everything above still applies to the default posture, which is what corporate policy governs.
**Required fix:** use profile-agnostic, uniquely-named kill-switch rules plus a documented restore strategy that (a) re-reads current policy at removal and only restores if the current values are the Encling-installed ones, (b) handles `NotConfigured`, (c) never falls back to a *looser* policy than Windows default, and (d) parses via PowerShell `Get-NetFirewallProfile` (locale-independent) or the registry instead of localized `netsh` output.

### W5 (High) — non-CSPRNG token on Windows (helper)
`load_or_create_token` (1133-1177): the `#[cfg(not(unix))]` fallback builds the 256-bit token from `nanos ^ (pid << 64)` — effectively ~64 bits anchored to process start time, fully guessable by any local process that can observe boot time. The token is the *only* authentication barrier on the named pipe (pipe peer credentials are not checked on Windows). Forged token ⇒ full control of the elevated helper: firewall policy changes, DNS changes, tunnel install (W3/W4 amplification).
**Required fix:** CSPRNG (`BCryptGenRandom` via windows-sys, or the `getrandom`/`rand::rngs::OsRng` crate). Add a regression test that two tokens generated in the same nanosecond/pid window differ (trivially true for CSPRNG, impossible to guarantee for the current derivation).

### W6 (Medium-High) — pipe SDDL too broad + single-instance DoS (helper)
SDDL `D:(A;;GA;;;SY)(A;;GA;;;BA)(A;;GRGW;;;AU)` (1221) gives **every authenticated user** read/write on the pipe. With W5 the token barrier is weak; even without it, a single-instance pipe (`CreateNamedPipeW …, 1, …`) lets any local user hold the pipe and block legitimate clients indefinitely (DoS). No client-identity verification (no `GetNamedPipeClientProcessId`, no impersonation-and-compare against the installing user's SID).
**Required fix:** write the installing user's SID into the SDDL at install time (`(A;;GRGW;;;<userSID>)` instead of `AU`), and optionally increase instances or verify the client process before processing.

### W7 (High) — secrets written with world-readable inherited ACLs on Windows (helper)
On Windows: the tunnel conf containing the **WireGuard private key** (`TempSecretFile`, 239-271 + 560 — `opts.mode(0o600)` is `#[cfg(unix)]` only), the auth token (`fs::write`, 1175 — the unix path's `0o640` doesn't apply), and `helper-state.json` (156) are created under `C:\ProgramData\Encling` (1359) with the default inherited DACL, under which files are readable by the local Users group. Any local user can harvest the private key + token.
**Required fix:** create these files with an explicit hardened DACL (SDDL `D:(A;;FA;;;SY)(A;;FA;;;BA)(A;;FA;;;<user>)` via `SECURITY_ATTRIBUTES`/`SetNamedSecurityInfo`), or place them under a pre-hardened directory created at install time. Zeroize-on-drop is already implemented and is fine.

### W8 (High) — tunnel conf deleted under a live auto-start service; no Windows boot recovery (helper)
`apply_connect_windows` drops the `TempSecretFile` (line ~594) immediately after `/installtunnelservice`, but the created `WireGuardTunnel$…` service is auto-start and its ImagePath re-reads that conf on every start — after reboot or service restart the conf no longer exists → tunnel dead and unexplained. Combined with W3's mismatch, "service crash recovery" is non-functional on Windows, and the auto-start service means a reboot silently re-establishes the VPN with **no** helper running (nothing on Windows invokes `--recover-firewall`; on Linux it is wired via `ExecStartPre` in the systemd unit). The kill-switch netsh state does persist across reboots (fail-closed), but the persisted *snapshot-restore* (W4) then runs against a post-reboot world.
**Required fix:** install the conf to a persistent hardened path (see W7), delete it only on tunnel uninstall; register a Windows boot-time recovery (service or scheduled task running `encling-helper --recover-firewall`).

### W9 (Medium) — IPv6 gaps (helper)
(a) DNS is configured only for IPv4 (`netsh interface ipv4 set dnsservers`, 577-586); there is no `netsh interface ipv6 set dnsservers` on the tunnel → IPv6-capable resolvers on the physical adapter remain candidates (DNS leak surface when the kill switch is off).
(b) `EnclingKillSwitch_AllowTunnel` allows only `localip=<IPv4 tunnel IP>` (807-818); the synthetic IPv6 tunnel address `fd00:10:8::<octet>` (525-551) is never allowed → with the kill switch armed, **all tunnel IPv6 traffic is blocked** (fail-closed connectivity bug, IPv6 effectively broken while armed).
(c) The comment at ~588 claims "block IPv6 outbound via firewall", but no such dedicated rule exists (only the default `blockoutbound` covers it while armed; nothing covers it when disarmed beyond AllowedIPs routing).

### W10 (Medium) — no tunnel-crash watchdog; no DHCP exception
If the tunnel service crashes while the kill switch is off, traffic leaks in cleartext until the next 2-second UI poll (which only *reports*; nothing re-arms protection). When the kill switch is armed, DHCP (UDP 67/68) is blocked by `blockoutbound` → lease expiry mid-session silently kills networking. Suggest a WFP-based provider or at minimum a helper-side watchdog that re-arms the kill switch on tunnel loss, plus a DHCP/RA allow rule.

### W11 (Medium) — no Windows uninstall cleanup / reboot persistence / revocation handling
`tauri.conf.json` has no `bundle` section (no MSI/NSIS), the helper is never installed as a Windows service, and there is no uninstaller code anywhere. Uninstalling the app therefore leaves: the auto-start `WireGuardTunnel$…` service (still tunneling!), kill-switch allow rules, `C:\ProgramData\Encling` (token/state/conf), and the keyring entry. `src/app.js:76-91` persists `deviceId` in `localStorage` and never revalidates; server-side device revocation does not remove local key material or stop an active tunnel.

### W12 (Low) — Tauri/UI hardening notes
- `src-tauri/src/main.rs:107-130`: `CreateFileW` on the pipe omits `SECURITY_SQOS_PRESENT | SECURITY_IDENTIFICATION` — server should not be able to impersonate above identification level.
- `await_loopback_code` (261): TOCTOU between the probe bind and the re-bind, and any local process can deliver a `code=` (PKCE verifier mitigates CSRF; acceptable, note only).
- `src/app.js`: access + refresh tokens in WebView `localStorage`; no CSP `<meta>` in `index.html`; `metric-time` is never updated (cosmetic).
- `open_oauth_url` scheme allow-list (`https://` | `http://127.0.0.1:`) is adequate.

---

## 4. Windows cross-check from Linux (Task 4) — honest record

| Attempt | Result |
|---|---|
| `cargo check --target x86_64-pc-windows-msvc` | **Not attempted** — no MSVC toolchain on this Linux host; would fail on link/download as the task anticipates. |
| `rustup target add x86_64-pc-windows-gnu` | Installed (network use for the toolchain explicitly permitted by Task 4). |
| helper `cargo check --target x86_64-pc-windows-gnu` | **FAILED — real defect (W1):** E0432 `ReadFile`/`WriteFile` (Storage::FileSystem) and `ConnectNamedPipe` (System::Pipes) unresolved. Reproduced twice (before and after the other workstream's concurrent edits; the second run also shows their in-flight E0063). |
| helper `cargo test` (Linux, baseline of this session) | **11/11 passed** at commit `0af6561` (later snapshot broken on Linux by the other workstream's WIP E0063 — not a WS G finding). |
| src-tauri `cargo check --target x86_64-pc-windows-gnu` | Fails in the **build script** (`tauri-winres` needs `x86_64-w64-mingw32-windres`; mingw not installed) — toolchain limitation, **not** evidence about the crate code. mingw was *not* installed (no need: `check` needs no linker, and installing a full mingw toolchain is out of scope). |
| src-tauri `cargo check` (Linux host target) | **PASS** after the W2 fix. |
| Scratch-crate parity proof (`/tmp/ws-test`) | The *exact* import surface used by both crates fails against `windows-sys 0.59.0` without `Win32_System_IO` and compiles clean with it → confirms W1 + W2 root cause and the sufficiency of the fix. |
| `cargo tree -i windows-sys@0.59.0 --target x86_64-pc-windows-gnu` (src-tauri) | `encling-desktop` is the only dependent → no feature-unification rescue; `windows-latest` CI must have been failing (W2). |

---

## 5. BLOCKED — live Windows runtime validation

**Prerequisites (exact):**
1. A **Windows 10/11 VM or GitHub `windows-latest` runner** (this host is Linux; the available lab has two Ubuntu KVM VMs only, per `security/unified-remediation/PROGRESS.md`).
2. On that runner: **WireGuard for Windows** installed (`wireguard.exe` + `wg.exe` on PATH), admin shell for helper execution, and — for W4 — one en-US image and one localized image, ideally one domain-joined to exercise GPO firewall policy.
3. Then run: helper `cargo test` on Windows (currently blocked by W1's compile error — fix first); manual scenarios: connect → verify actual interface name (W3), DNS (`Get-DnsClientServerAddress`), kill-switch arm/disarm → `Get-NetFirewallProfile` before/during/after (W4), reboot with tunnel installed (W8), uninstall residue (W11), pipe access as a second low-priv user (W5/W6).

Untestable-from-Linux claims that remain **source-verified but runtime-unverified**: exact `wireguard.exe` tunnel-name derivation (W3 — high-confidence, documented WireGuard-for-Windows behavior), localized `netsh` output shapes (W4.3), ProgramData inherited ACL readability (W7 — high-confidence Windows default), and reboot behavior of the tunnel service (W8).

## 6. Changes made by WS G

| File | Change |
|---|---|
| `apps/desktop/src-tauri/Cargo.toml` | Added `Win32_System_IO` to `windows-sys` features (fixes W2) + explanatory comment. |
| `apps/desktop/src-tauri/src/main.rs` | Added `windows_compile_guard` regression test for the feature (W2). |
| `security/unified-remediation/findings-windows.md` | This report (the one permitted new file). |

**Tests run:** `src-tauri cargo test` → 1 passed / 0 failed (new guard test). Helper Linux `cargo test` → 11/11 at baseline `0af6561` (helper is read-only for WS G; its later working-tree state is owned by the other workstream). **Helper fixes required (W1, W3-W11) are listed in §3 for the helper workstream to apply — WS G is read-only on `apps/desktop/helper`.**
