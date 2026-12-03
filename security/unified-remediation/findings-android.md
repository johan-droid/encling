# Workstream F — Android Client Audit & Remediation (`apps/android`)

**Scope**: `apps/android/**` only. Baseline commit `0af656167845f58437397cccc17391fa0a313e82` (`main`).
**Method**: full read of all 13 Android source/build files; cross-checked server contract in `apps/api/src/routes/nodes.ts` (read-only); static audit only — no Android SDK/device available locally.
**Rules honored**: no git commits; no files under `security/phase-*` touched; no secrets in this report; only `apps/android` edited plus this single new findings file.

---

## 1. Confirmed defects (all fixed in this workstream)

Severity reflects demonstrated impact per the audit skill's anchors (confirmed records only).

### F-1 — Reconnect state machine wedges permanently after network switch — **High**
- **Where**: `apps/android/app/src/main/java/app/encling/tunnel/EnclingTunnel.kt` (network callback, was lines ~229–266)
- **Root cause**: reconnection was attempted only from `NetworkCallback.onAvailable` **while** the state was `Reconnecting`. On a typical network switch Android delivers `onAvailable(newNetwork)` **before** `onLost(oldNetwork)`, so by the time `onLost` transitioned `Connected → Reconnecting`, no further `onAvailable` event arrived. The app stayed in "Reconnecting — traffic blocked" indefinitely; only a manual disconnect/reconnect recovered.
- **Fix**: extracted an idempotent `attemptReconnect()` (in-flight `AtomicBoolean` guard, `lastConfig` reference check so a concurrent `disconnect()`/`connect()` always wins). `onLost` now schedules a delayed retry (500 ms grace) after marking `Reconnecting`, and `onAvailable` triggers the same path. A failed re-handshake returns to `Reconnecting` (retryable on the next network event) instead of terminal `Error`; expiry during reconnect tears down fail-closed. `lastConfig`/`activeRegion`/`lastHandshakeEpochMs` marked `@Volatile` (read from callback threads).

### F-2 — Expired VPN leases silently re-established — **Medium**
- **Where**: `EnclingTunnel.kt` — `restoreIfRunningOrRecover()`, `connect()`; previously `expiresAt` was persisted but never checked anywhere.
- **Root cause**: boot restore (`EnclingBootReceiver`), process-death recovery, and network-change reconnects re-established the persisted session regardless of lease expiry, hammering a server-side-revoked peer and reporting a misleading "handshake timed out".
- **Fix**: new pure, fail-closed helper `TunnelConfigBuilder.isSessionExpired(expiresAtIso8601, nowEpochMs)` (unparseable expiry ⇒ expired). Enforced in `connect()` (rejects with `session_expired` error), in the restore path (clears the persisted session instead of reconnecting), and in `attemptReconnect()` (tears down to `Ready`).

### F-3 — Unexpected tunnel teardown leaves restorable stale session — **Medium**
- **Where**: `EnclingTunnel.onStateChange()`
- **Root cause**: if the backend reported `DOWN` while the UI state was `Connected` (user/system revoked the VPN, always-on toggle, service revocation), the app only reset the UI state; the persisted `active_session` and the network watcher survived, so the next boot/process death silently reconnected the VPN against user intent.
- **Fix**: `disconnect()` now sets an `expectingDown` flag; `onStateChange` treats a `Connected → DOWN` transition without that flag as an unexpected revocation and fails closed — clears the persisted session, resets config/handshake bookkeeping, unregisters the watcher.

### F-4 — Device key / registered pubkey desync after key loss — **Medium**
- **Where**: `apps/android/app/src/main/java/app/encling/ui/MainActivity.kt` `connectToNode()`; `EnclingTunnel.getOrCreateKeyPair()`
- **Root cause**: `connectToNode` read `device_id` **before** ensuring the WireGuard keypair exists. If `wg_private_key` was lost (Keystore corruption, failed decrypt), `getOrCreateKeyPair()` regenerated the key and cleared `device_id` — but too late: the session had already been created against the old device record whose public key no longer matched, guaranteeing handshake failure. Additionally, a corrupt stored key made `Key.fromBase64` throw an uncaught exception (crash on connect).
- **Fix**: `connectToNode` resolves the keypair first, then reads `device_id` (registration decision now always uses the key actually in use). `getOrCreateKeyPair` treats an unparseable stored key as missing: removes it and regenerates, reusing the existing invalidation path that clears `device_id`/`active_session`.

### F-5 — OAuth callback accepted from spoofed schemes — **Low**
- **Where**: `MainActivity.handleOAuthIntent()` — `if (data.scheme == "app.encling" || data.host == "encling.app")`
- **Root cause**: host-only matching accepted arbitrary-scheme callbacks such as `evil://encling.app/auth/callback` or `http://encling.app/...`. Direct impact is limited (PKCE binds the code to the verifier, which never leaves the app), but it weakens the redirect contract.
- **Fix**: `AuthManager.isAuthCallback(scheme, host)` (pure, unit-tested) requires an exact match against one of the two registered intent-filter pairs: `app.encling://auth` or `https://encling.app`. `MainActivity` uses it.

### F-6 — Access token stored in plaintext SharedPreferences — **Low**
- **Where**: `AuthManager` — `putPlain("access_token", …)` / `getPlain("access_token")`
- **Root cause**: the class contract encrypts sensitive secrets (refresh token, WG key) but the bearer access token was plaintext, readable by anything with file access to the prefs store.
- **Fix**: access token now stored/read via the Keystore-encrypted path; `migratePlaintextAccessToken()` runs at startup to upgrade legacy installs and delete the plaintext entry. `MainActivity.withAccessToken` additionally attempts one refresh when no access token is present instead of failing all API calls until re-sign-in.

### F-7 — DNS servers truncated to the first array entry — **Low** (latent High if IPv6 DNS is deployed)
- **Where**: `apps/android/app/src/main/java/app/encling/auth/ApiClient.kt` `createSession()` — `obj.getJSONArray("dns").getString(0)`
- **Root cause**: the API returns `dns` as an array (current server sends `["10.8.0.1"]`; `allowedIps` already include `::/0`), but the client kept only element 0. Any additional DNS server — in particular an IPv6 one — was silently dropped and never reached the VpnService resolver, defeating the IPv4+IPv6 DNS requirement.
- **Fix**: `SessionConfig.formatDnsServers(list)` (trim/dedupe/blank-filter, comma-joined — WireGuard's `DNS =` accepts a list and wireguard-android applies each to `VpnService.Builder.addDnsServer`); `ApiClient` feeds the whole array through it; `buildWireGuardConfig` omits the DNS line when empty.

### F-8 — Keystore master-key creation race across instances — **Low**
- **Where**: `KeyStoreCrypto.kt`
- **Root cause**: `MainActivity` and `EnclingBootReceiver` create separate `KeyStoreCrypto` instances; a concurrent first use could each generate `encling_master_key`, the second `generateKey()` overwriting the alias and permanently destroying all data encrypted under the first key (WG key "lost", forced re-registration).
- **Fix**: key creation, encryption and decryption now serialize on a process-wide companion lock.

### F-9 — Boot-time crash / orphaned device records — **Low**
- **Where**: `EnclingBootReceiver.kt`; `MainActivity.onSignOut`
- **Root cause**: an exception during boot restore crashed the receiver process; `signOut()` (`clearAll()`) destroyed the local device key and `device_id` without deleting the server-side device record, orphaning it (quota-relevant).
- **Fix**: boot restore wrapped in `runCatching` (fail-safe, `goAsync` result always finished); sign-out now makes a best-effort `DELETE /v1/devices/{id}` before wiping local secrets.

## 2. Audit areas checked — no defect confirmed

- **Manifest / service**: GoBackend `VpnService` correctly declared with `BIND_VPN_SERVICE`, `specialUse` FGS type + subtype property, non-exported; boot receiver non-exported with only `BOOT_COMPLETED`/`MY_PACKAGE_REPLACED`; `allowBackup=false`; no cleartext.
- **Sensitive data in logs**: no `Log`/`print` calls anywhere in `apps/android` — nothing sensitive is logged.
- **PKCE flow**: verifier is 32 random bytes from `SecureRandom`, persisted encrypted, single-use, removed before exchange; callback interception is harmless because the code alone is useless without the verifier.
- **Always-on / lockdown**: OS-level always-on/lockdown cannot be enforced from app code; UI directs the user to system VPN settings; unexpected revocation now handled fail-closed (F-3). `LockdownStatus.lockdownActive` remains honestly `null` (cannot be verified outside `VpnService`).
- **IPv6 routes**: `::/0` capture pairs with a derived `fd00:10:8::<octet>/128` interface address; no per-app split tunneling is claimed.
- **Handshake verification**: `setState(UP)` is never trusted alone — a strictly newer handshake timestamp is required (both initial connect and reconnect), pre-existing logic retained and unit-tested.

## 3. Tests added (JVM unit tests, `apps/android/app/src/test/`)

- `TunnelConfigAndHandshakeTest.kt` (extended): `formatDnsServers` (IPv4+IPv6 preserved, trim/dedupe/blank-skip, empty), multi-DNS `DNS = 10.8.0.1, fd00:10:8::1` in built config, DNS line omitted when empty, `isSessionExpired` (past / exactly-now / future / unparseable ⇒ fail-closed). Pre-existing IPv6-address + fresh-handshake tests unchanged and still satisfied.
- `AuthRedirectTest.kt` (new): exact-match acceptance for the two registered (scheme, host) pairs; rejection of spoofed schemes/hosts, missing components, and the previously-accepted host-only match.

## 4. Build / test execution — **BLOCKED**

- **BLOCKED**: cannot compile or run `testDebugUnitTest`/`lintDebug` on this host.
  - Prerequisites missing: JDK 17 (no `java`, no `/usr/lib/jvm`), Android SDK (`ANDROID_HOME` unset, no `~/Android`, no `sdkmanager`/`adb`), Gradle (no `gradle` binary, no `~/.gradle`, and **no `gradlew` wrapper** in `apps/android`), no Kotlin compiler.
  - Per task constraints the SDK was **not** installed. CI (`.github/workflows/android.yml`) defines the authoritative build path: working-dir `apps/android`, Temurin JDK 17, Gradle **8.10.2** via `gradle/actions/setup-gradle`, command `gradle testDebugUnitTest lintDebug` (tag pushes also run `gradle assembleRelease`). Note the repo intentionally has no wrapper; CI supplies the version.
  - Consequence: the fixes above are **static-review verified only** (manual trace of every changed call path; referential-equality and `@Volatile` semantics checked). They have **not** been compiled or executed. First CI run on a PR touching `apps/android` will exercise them.

## 5. Residual risks / notes for other workstreams

- **Server sends only one DNS entry** (`apps/api/src/routes/nodes.ts:88`: `dns: ["10.8.0.1"]`) while advertising `::/0` capture — the client now preserves any array the server sends, but deploying an IPv6 DNS server is an **API/infra** decision (out of Workstream F scope).
- The API exposes no `GET /v1/devices`, so the client cannot detect a device record deleted out-of-band; `createSession` failure is the only signal (matches UR-03 register item).
- Keystore-encrypted store depends on Android Keystore availability; GCM decrypt failures are treated as "key missing" and regenerate (documented invalidation path). No user-authentication binding (`setUserAuthenticationRequired`) is used, so credential changes do not invalidate the master key — acceptable for a background-restorable VPN secret, noted for the threat model.
- Live on-device verification (real handshake, network-switch behavior, boot restore, lockdown matrix) remains **BLOCKED** on Android SDK + emulator/device — same prerequisite set as §4.

---

# Addendum — Expired-session restoration defect (unified remediation campaign)

**Baseline**: `main` @ `6b8a0f4ee7956e7e0e62b064b35be4cdde61ff0e`
**Files**: `apps/android/app/src/main/java/app/encling/tunnel/SessionLease.kt` (new),
`EnclingTunnel.kt`, `TunnelConfigBuilder.kt`, `apps/android/app/src/test/java/app/encling/SessionLeaseRestoreTest.kt` (new)

## F-10 — A running tunnel was restored as `Connected` even with an expired lease — **High**

- **Where**: `EnclingTunnel.restoreIfRunningOrRecover()` → `recoverIfTunnelUp()`.
- **Root cause**: restore accepted *either* a running backend **or** a persisted lease, and the
  persisted expiry was only implicitly checked (the earlier `isSessionExpired` check was applied on
  `connect`, but the recovery path re-read the persisted config and established the watcher before
  proving the lease was still valid). A stale lease with a stale handshake therefore produced a
  truthful-looking `Connected` state, and the app kept a revoked session alive across process death
  and reboot. Additionally the disconnect path cleared UI state even when the backend teardown failed.
- **Fix** (all in production code, no mocks):
  - `SessionRestorePolicy.decide(persisted, running, nowMs)` is a pure, fail-closed state machine:
    absent → nothing, unparseable/missing expiry → `ClearLease`, expired → `ClearLease`,
    unexpired but backend not running → `Recover`, unexpired + running + fresh handshake → `Restore`.
    A stale handshake (`> MAX_HANDSHAKE_AGE_MS = 180_000`) can never restore `Connected`.
  - `SessionRecovery.stateFor(decision)` maps the decision to the UI state, and
    `disconnectState(backendDown, teardownFailed)` reports `Error` (recovery required) instead of a
    false `Disconnected` when teardown failed.
  - `SessionLeaseWatchdog` expires the lease while the app is alive and invokes a safe disconnect
    callback; it is cancelled on every teardown.
  - `EnclingTunnel` now injects `clock: () -> Long` and `sleeper: suspend (Long) -> Unit`, so tests
    use a deterministic clock and never sleep. Restore now verifies the lease **before** trusting the
    backend, tears down a backend that has no valid lease, and clears persisted state on
    expired/malformed/missing leases.
- **Regression tests** — `SessionLeaseRestoreTest.kt` (13 JVM tests) cover the nine required cases:
  1. backend running + expired lease + stale handshake → never `Connected`;
  2. backend running + expired lease + recent handshake → never `Connected`;
  3. backend running + unexpired lease + valid handshake → restores `Connected`;
  4. backend absent + expired lease → clears stale state;
  5. malformed persisted expiry → fails closed;
  6. missing lease → fails closed;
  7. reboot/process death with expired lease → does not restore the tunnel;
  8. lease expires while the app is active → safe disconnect (watchdog);
  9. backend disconnect failure → truthful non-`Connected`/recovery-required state.

## Verification status of this addendum

| Check | Result |
|---|---|
| Source review of every changed call path | PASS |
| JVM unit tests written (`SessionLeaseRestoreTest.kt`) | Present (13 `@Test`) |
| `gradle testDebugUnitTest lintDebug` | **BLOCKED** — no JDK 17, Android SDK, Gradle or emulator/device on this host |
| On-device `VpnService` lifecycle (reboot, process death, lease expiry, DNS, kill switch) | **BLOCKED** — requires a physical device or emulator |

The `.github/workflows/android.yml` job (`ubuntu-latest`, Temurin 17, Gradle 8.10.2,
`gradle testDebugUnitTest lintDebug`) is the authoritative execution path for these tests.
