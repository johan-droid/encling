# Known Limitations & Residual Risk

**Baseline**: `main` @ `6b8a0f4ee7956e7e0e62b064b35be4cdde61ff0e` · branch
`security/remediation-w3-w12-android-api-audit`. Every limitation below is a deliberate, documented
residual, not an unaddressed finding.

## 1. Verification limits (this environment)

- **Windows runtime behaviour is not executed here** (Linux host). Windows-only tests are compiled on
  every platform (Windows-target clippy clean) and run on `windows-latest` in `desktop.yml`. All Windows
  fixes are therefore **source-reviewed and unit-policy-tested, not runtime-verified** in this campaign.
- **`src-tauri` cannot be cross-checked for Windows** on this host (`tauri-winres` needs
  `x86_64-w64-mingw32-windres`). Linux tests pass.
- **Android code cannot be compiled or executed here** (no JDK 17, Android SDK, Gradle wrapper or
  device). The 13 `SessionLeaseRestoreTest` cases and the existing `TunnelConfigAndHandshakeTest`/
  `AuthRedirectTest` cases are executed by `android.yml` on CI, not in this environment.
- **CI run URLs/statuses are not observable** from this host; workflow files were reviewed, not run.
- **No manual Windows scenario testing**: localized `netsh` output, GPO-managed policy, reboot
  recovery, uninstall residue, and a second low-privilege user remain to be observed.

## 2. Design-level limitations

- **Firewall enforcement uses `netsh`** to set the three profile policies. The snapshot uses
  locale-independent PowerShell `Get-NetFirewallProfile`, and apply/restore is verified by re-reading the
  profile; a localized or redirected failure fails closed, but a kernel-level WFP callout would remove
  the dependency on external command output.
- **Watchdog is in-process**: if the helper itself is killed, the fail-closed kill switch is re-armed
  by the boot recovery task (`EnclingFirewallRecovery`) on the next boot, not instantly.
- **Tauri SQOS `SECURITY_IDENTIFICATION`** limits impersonation, but the helper's expected-client-SID
  check is what authorizes a caller; both are required.
- **Filesystem ACLs** are enforced with Windows security descriptors and write-then-replace; a protected
  DACL is verified after every write, but a privileged process at a higher integrity level can still
  bypass file ACLs (inherent to the Windows object model).
- **Token entropy** relies on `BCryptGenRandom`; if the CSPRNG fails, the helper refuses to start
  rather than falling back to weaker entropy.
- **Android**, as before: the Keystore store depends on Android Keystore availability, GCM decrypt
  failures regenerate the key (documented), and no user-authentication binding is used for the
  background-restorable VPN secret (note for threat model).
- **API admin bootstrap** requires `ENROLL_ADMIN_TOKEN` to be provisioned out-of-band with at least 32
  characters; without it no admin can be created, by design (no default credentials).
- **Audit attribution** is stable per admin id; deleting an admin who authored audit rows would destroy
  historical attribution, so admin rows are soft-suspended rather than deleted.

## 3. Out-of-scope items (other workstreams)

- The API sends a single IPv4 DNS server (`apps/api/src/routes/nodes.ts`) while advertising `::/0`;
  deploying an IPv6 DNS server is an API/infra decision. The client now preserves whatever list it is
  given.
- There is no `GET /v1/devices`, so the Android client cannot detect a device record deleted
  out-of-band; a failed `createSession` is the only signal.
- IPv6 tunnelling is declared unsupported on Windows and its egress is explicitly blocked; true dual-stack
  support is a protocol/relay change, not a desktop fix.
