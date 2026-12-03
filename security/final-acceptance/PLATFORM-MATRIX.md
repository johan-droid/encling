# Platform Matrix

Status is per *runtime observation*, not per source presence. `VERIFIED` = executed on that platform and
observed; `IMPLEMENTED` = code + automated tests exist, runtime not executed here; `BLOCKED` = runtime
unavailable; `NOT SUPPORTED` = deliberately out of scope.

| Platform / OS | Component | Build | Unit/integration tests | Runtime scenario | Verdict |
|---|---|---|---|---|---|
| Ubuntu 24.04 | Node agent (`encling-node-agent`) | PASS (`cargo build --release --locked`) | PASS 7 tests | BLOCKED (lab VMs absent) | IMPLEMENTED, runtime BLOCKED this pass |
| Ubuntu 24.04 | Privileged helper (Linux path) | PASS | PASS (included in 33) | BLOCKED (lab VMs absent) | IMPLEMENTED |
| Ubuntu 24.04 | Infra provisioning (cloud-init, nftables, Unbound, systemd) | PASS (`test-infra-templates.sh`) | PASS template assertions | BLOCKED | IMPLEMENTED |
| Linux (desktop UI) | Tauri app | PASS (`cargo check`) | PASS 4 tests | BLOCKED (no display/session run) | IMPLEMENTED |
| Windows 10/11 x64 | Helper (`encling-helper` service) | PASS cross-compile check/clippy; release build on host only | 21 policy tests PASS; 8 Windows-only tests **not executed** | BLOCKED | IMPLEMENTED, **runtime BLOCKED** |
| Windows 10/11 x64 | Tauri app | Cross-build BLOCKED (`tauri-winres` + missing windres) | 4 tests PASS on Linux | BLOCKED | IMPLEMENTED, **build+runtime BLOCKED** |
| Windows 10/11 x64 | Installer/service/boot task | Source + plan tests | BLOCKED | BLOCKED | IMPLEMENTED, **runtime BLOCKED** |
| Android 8.0+ (API 26+) | Client (`app.encling`) | BLOCKED (no JDK/SDK/Gradle) | 24 JVM tests written, not compiled | BLOCKED (no device/emulator) | IMPLEMENTED, **build+runtime BLOCKED** |
| Cloudflare Workers + D1 / local SQLite | API | PASS typecheck | PASS 24 tests | Local test runtime only | VERIFIED (test runtime) |
| Any | Documentation, workflows | PASS syntax | n/a | CI not executed | PARTIAL |

## Supported / unsupported claims

| Claim | Reality |
|---|---|
| "Linux, Windows, Android clients" | Implemented on all three; only Linux has prior live-lab evidence; Windows/Android runtime gates are open. |
| "Self-hosted, no billing, invitation-only" | Accurate; no signup, payment or hosted infrastructure exists in the repo. |
| "Kill switch" | Linux and Windows only; Android relies on OS always-on/lockdown, not an in-app kill switch. |
| "IPv6" | IPv6 tunnelling is **not** implemented; Windows blocks IPv6 egress, Android captures `::/0`, Linux node policy handles IPv6. Must not be marketed as dual-stack. |
| "Split tunnelling / multi-hop" | Not implemented. |
| "Protected DNS" | Implemented on all clients; leak behaviour only previously observed in the Linux lab. |
| "Admin audit trail" | Implemented with stable admin identity and atomic writes; verified in API tests only. |

## Environment gaps that produce BLOCKED

| Gap | Needed |
|---|---|
| No Windows OS/VM | `windows-latest` runner or Windows VM, WireGuard for Windows, administrator rights |
| No MinGW resource compiler / linker | `mingw-w64` (`x86_64-w64-mingw32-gcc`, `windres`) for cross-build and test-binary link |
| No JDK 17 / Android SDK / Gradle | Temurin 17, Android SDK platform + build-tools, Gradle 8.10.2 |
| No Android device/emulator | Physical device or AVD with `adb` |
| No QEMU lab images | Node + client VM images used in the earlier campaign |
| No GitHub network access | CI run URLs, logs, statuses |
