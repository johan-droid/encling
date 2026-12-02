# Phase A — Repository Baseline (`phase-4.1`)

- **Captured At**: `2026-12-02T22:53+05:30`
- **Branch**: `main`
- **HEAD Commit SHA**: `7e8225f4ac65747dc2dc8d71d4e78a22d8ad31f9`
- **Working Tree State**: Dirty (27 modified tracked files + 13 untracked files/directories from Phases 1–4; zero source edits made prior to recording this baseline).

## Toolchain & Host Environment Versions

| Component | Version / Status |
|---|---|
| Host OS | Pop!_OS 24.04 (`Linux pop-os 7.2.15-76070215-generic x86_64`) |
| Rust (`rustc` / `cargo`) | `1.98.1` |
| Node.js / npm | `v24.22.1` / `11.19.1` |
| Java / Gradle / Android SDK | **Not installed** (`java: command not found`, `gradle: command not found`, no `adb`) |
| Windows Cross-Compiler (`mingw-w64`) | **Not installed** |
| Networking Utilities | `nft` (`/usr/sbin/nft`), `ip` (`/usr/sbin/ip`), `resolvectl` (`/usr/bin/resolvectl`), `tcpdump` (`/usr/bin/tcpdump`), `curl`, `systemctl` present; `wg`, `wg-quick`, `dig`, `unbound` **not installed** |
| Privileges | Unprivileged user `uid=1000` (`NO_SUDO` — `sudo -n true` fails; `ip link add ... type wireguard` and `tcpdump` fail with `Operation not permitted`) |
| VM Runtimes | `/dev/kvm` exists (`crw-rw----+`), `docker 29.1.3` installed; **`qemu-system-x86_64`, `virsh`, `VBoxManage`, `multipass`, `lxc`, `cloud-localds` are NOT installed** |

## Baseline Verification Results (Before Any Phase 4.1 Edits)

| Suite | Command | Result | Observed Output |
|---|---|---|---|
| Infra static checks | `./infra/test-infra-templates.sh` | **PASS** | Shell syntax, `nftables.conf.tmpl` rendering, systemd directives, `git grep` secret scan |
| Control Plane API | `cd apps/api && npm run typecheck && npm test` | **PASS** | `tsc --noEmit` exit `0`; `vitest run` 4 files, **14/14 passed** |
| Rust Node Agent | `cd apps/node-agent && cargo test && cargo build` | **PASS** | **6/6 passed**, clean build |
| Desktop Helper | `cd apps/desktop/helper && cargo test && cargo build` | **PASS** | **9/9 passed**, clean build |
| Desktop Tauri App | `cd apps/desktop/src-tauri && cargo check` | **PASS** | Clean check (`x86_64-unknown-linux-gnu`) |
| Android Gradle / Device | — | **BLOCKED** | No JDK, Gradle, Android SDK, or emulator/device |
| Windows Target / Live Host | — | **BLOCKED** | No Windows host or cross-compiler |
| Live Two-VM Linux Lab | — | **BLOCKED** | No QEMU/KVM/libvirt/VirtualBox VM binary or `sudo` privilege available |
