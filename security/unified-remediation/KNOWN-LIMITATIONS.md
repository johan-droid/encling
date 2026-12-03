# Encling — Known Limitations & Blockers

1. **Android Live Build & Physical-Device Validation — BLOCKED**
   - Host lacks JDK 17, Android SDK, Gradle, and physical Android hardware/emulator. All Workstream F fixes (`EnclingTunnel.kt`, `ApiClient.kt`, `AuthManager.kt`, `KeyStoreCrypto.kt`, `MainActivity.kt`, `EnclingBootReceiver.kt`) are static-review verified only and have not been compiled or executed on Android.
2. **Windows Live Build & Runtime Validation — BLOCKED**
   - Host is Linux without a Windows VM or `mingw-w64` windres toolchain. While `W1`/`W2` (`Win32_System_IO`) were fixed and CI (`desktop.yml`) now targets `windows-latest` for `encling-helper` and `src-tauri`, `W3`–`W12` in [findings-windows.md](file:///home/ashutoshsahoo/Downloads/Encling%20/encling/security/unified-remediation/findings-windows.md) remain open and unexecuted on Windows.
3. **External OAuth Provider Redirects — BLOCKED**
   - Google/GitHub client credentials and live callback redirects were not tested in the offline QEMU lab; authentication testing exercised PKCE `/v1/auth/token`, `/v1/auth/refresh`, and `requireAuth` locally via seeded `auth_codes`.
4. **Independent Public IP Egress Differentiation — BLOCKED in Local QEMU Lab**
   - QEMU user-mode (`slirp`) NAT on both VMs shares the host's public IP; tunnel egress through VM A (`wg0 -> ens3` masquerade) was proven via `tcpdump`, while distinct external exit IPs require a multi-host or cloud test node.
5. **No Automatic Binary Rollback**
   - Upgrades of `encling-node-agent` and `encling-helper` preserve keys, state, and active firewall rules across service restarts, but binary rollback requires manual re-installation of the prior binary.
