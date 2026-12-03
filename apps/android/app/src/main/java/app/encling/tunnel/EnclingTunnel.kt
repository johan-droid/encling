package app.encling.tunnel

import android.content.Context
import android.net.ConnectivityManager
import android.net.Network
import android.net.NetworkCapabilities
import android.net.NetworkRequest
import android.net.VpnService
import app.encling.auth.KeyStoreCrypto
import app.encling.auth.SessionConfig
import com.wireguard.android.backend.GoBackend
import com.wireguard.android.backend.Tunnel
import com.wireguard.config.Config
import com.wireguard.crypto.KeyPair
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.SupervisorJob
import kotlinx.coroutines.delay
import kotlinx.coroutines.Job
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.launch
import kotlinx.coroutines.withContext
import org.json.JSONArray
import org.json.JSONObject
import java.time.Instant
import java.util.concurrent.atomic.AtomicBoolean

data class LockdownStatus(
    val vpnPrepared: Boolean,
    val activeVpnTransport: Boolean,
    // Null when OS-level "Block connections without VPN" cannot be verified outside VpnService.
    val lockdownActive: Boolean?
)

object TunnelConfigBuilder {
    /**
     * Fail-closed lease expiry check: an expired or unparseable expiry must never be
     * silently re-established at boot, after process death, or after a network change.
     */
    fun isSessionExpired(expiresAtIso8601: String, nowEpochMs: Long): Boolean {
        val expiry = sessionExpiryEpochMs(expiresAtIso8601) ?: return true
        return nowEpochMs >= expiry
    }

    /** Parsed lease expiry, or null when it is missing or unverifiable. */
    fun sessionExpiryEpochMs(expiresAtIso8601: String): Long? =
        runCatching { Instant.parse(expiresAtIso8601).toEpochMilli() }.getOrNull()

    /** Milliseconds left on the lease; null when the expiry cannot be verified. */
    fun sessionRemainingMs(expiresAtIso8601: String, nowEpochMs: Long): Long? =
        sessionExpiryEpochMs(expiresAtIso8601)?.minus(nowEpochMs)

    fun deriveCaptureIpv6Address(ipv4Cidr: String): String? {
        val hostPart = ipv4Cidr.substringBefore("/").split(".")
        if (hostPart.size != 4) return null
        val octet = hostPart[3].toIntOrNull() ?: return null
        if (octet !in 2..254) return null
        return "fd00:10:8::$octet/128"
    }

    fun buildWireGuardConfig(privateKeyBase64: String, session: SessionConfig): String {
        val addresses = mutableListOf(session.address)
        if (session.allowedIps.any { it == "::/0" }) {
            deriveCaptureIpv6Address(session.address)?.let { addresses.add(it) }
        }
        return buildString {
            appendLine("[Interface]")
            appendLine("PrivateKey = $privateKeyBase64")
            appendLine("Address = ${addresses.joinToString(", ")}")
            if (session.dns.isNotBlank()) {
                appendLine("DNS = ${session.dns}")
            }
            appendLine()
            appendLine("[Peer]")
            appendLine("PublicKey = ${session.peerPublicKey}")
            appendLine("Endpoint = ${session.endpoint}")
            appendLine("AllowedIPs = ${session.allowedIps.joinToString(", ")}")
            appendLine("PersistentKeepalive = ${session.keepalive}")
        }
    }

    fun isFreshHandshake(observedHandshakeEpochMs: Long, previousHandshakeEpochMs: Long): Boolean {
        return observedHandshakeEpochMs > 0L && observedHandshakeEpochMs > previousHandshakeEpochMs
    }
}

class EnclingTunnel(
    private val context: Context,
    private val crypto: KeyStoreCrypto,
    // Deterministic seams: tests inject a fake clock and an immediate sleeper, so no
    // test depends on wall-clock timing or real delays.
    private val clock: () -> Long = System::currentTimeMillis,
    private val sleeper: suspend (Long) -> Unit = { delay(it) }
) : Tunnel {

    // One GoBackend instance per app process.
    private val backend: GoBackend by lazy { GoBackend(context.applicationContext) }
    private val scope = CoroutineScope(SupervisorJob() + Dispatchers.IO)
    private val _state = MutableStateFlow<VpnState>(VpnState.SignedOut)
    val state: StateFlow<VpnState> = _state

    // Read from ConnectivityManager callback threads as well as coroutine contexts.
    @Volatile
    private var activeRegion: String = ""
    @Volatile
    private var lastConfig: SessionConfig? = null
    @Volatile
    private var lastHandshakeEpochMs: Long = 0L
    private var networkCallback: ConnectivityManager.NetworkCallback? = null

    // True while a user-initiated disconnect is tearing the backend down; lets onStateChange
    // distinguish expected DOWN from an unexpected revocation (always-on toggle, system revoke).
    @Volatile
    private var expectingDown = false

    // Guards against concurrent reconnect attempts after network switches.
    private val reconnectInFlight = AtomicBoolean(false)

    // Watches the persisted lease while connected so an expiry tears the tunnel
    // down instead of forwarding traffic past the lease.
    private var leaseWatchdog: Job? = null

    private companion object {
        // Grace period after onLost before probing the (possibly already-active) new network.
        const val RECONNECT_DELAY_MS = 500L
        const val HANDSHAKE_POLL_INTERVAL_MS = 400L
    }

    override fun getName(): String = "encling"

    override fun onStateChange(newState: Tunnel.State) {
        if (newState == Tunnel.State.DOWN &&
            (_state.value is VpnState.Connected || _state.value is VpnState.Reconnecting)
        ) {
            leaseWatchdog?.cancelQuietly()
            leaseWatchdog = null
            if (!expectingDown) {
                // Tunnel went down outside disconnect() (e.g. user/system revoked the VPN):
                // fail closed — drop the persisted session so it cannot be silently restored
                // at boot or after process death, and stop watching for network switches.
                lastConfig = null
                lastHandshakeEpochMs = 0L
                clearPersistedSession()
                unregisterNetworkSwitchWatcher()
            }
            _state.value = VpnState.Ready
        }
    }

    fun setInitialState(signedIn: Boolean) {
        _state.value = if (signedIn) VpnState.Ready else VpnState.SignedOut
    }

    fun reportError(message: String, code: String? = null) {
        _state.value = VpnState.Error(message, code)
    }

    fun getOrCreateKeyPair(): KeyPair {
        val existingPriv = crypto.getDecrypted("wg_private_key")
        if (existingPriv != null) {
            val existing = runCatching {
                KeyPair(com.wireguard.crypto.Key.fromBase64(existingPriv))
            }.getOrNull()
            if (existing != null) return existing
            // Stored key is corrupt (e.g. truncated/corrupted ciphertext): drop it and
            // regenerate below so the device re-registers a matching public key instead
            // of crashing on Key.fromBase64.
            crypto.remove("wg_private_key")
        }
        // Keystore key missing or invalidated: clear stale device_id so client re-registers matching pubkey.
        crypto.remove("device_id")
        crypto.remove("active_session")
        val kp = KeyPair()
        crypto.putEncrypted("wg_private_key", kp.privateKey.toBase64())
        return kp
    }

    suspend fun connect(region: String, session: SessionConfig) {
        if (TunnelConfigBuilder.isSessionExpired(session.expiresAt, clock())) {
            _state.value = VpnState.Error(
                SessionRestorePolicy.MESSAGE_SESSION_EXPIRED,
                SessionRestorePolicy.CODE_SESSION_EXPIRED
            )
            return
        }
        activeRegion = region
        lastConfig = session
        persistActiveSession(region, session)
        _state.value = VpnState.Connecting(region)

        val kp = getOrCreateKeyPair()
        val configText = TunnelConfigBuilder.buildWireGuardConfig(kp.privateKey.toBase64(), session)

        val parsed = withContext(Dispatchers.IO) {
            Config.parse(configText.byteInputStream())
        }

        val previousHandshake = lastHandshakeEpochMs
        withContext(Dispatchers.IO) {
            backend.setState(this@EnclingTunnel, Tunnel.State.UP, parsed)
        }

        // State UP does not prove the server answered: require a strictly newer handshake.
        val freshHandshake = waitForFreshHandshake(previousHandshake, timeoutMs = 10_000)
        if (freshHandshake == null) {
            tearDownTunnel()
            _state.value = VpnState.Error("WireGuard handshake timed out")
            return
        }

        lastHandshakeEpochMs = freshHandshake
        _state.value = VpnState.Connected(
            region = region,
            connectedAtEpochMs = clock()
        )
        registerNetworkSwitchWatcher()
        startLeaseWatchdog(session.expiresAt)
    }

    suspend fun disconnect() {
        cancelLeaseWatchdog()
        unregisterNetworkSwitchWatcher()
        clearPersistedSession()
        lastConfig = null
        lastHandshakeEpochMs = 0L
        reconnectInFlight.set(false)
        val stopped = tearDownTunnel()
        // Never report Ready when the backend refused to stop: that would claim a
        // disconnection that did not happen while traffic keeps flowing.
        _state.value = SessionRecovery.disconnectState(stopped)
    }

    /** Stops the backend tunnel without treating an expected DOWN as a revocation. */
    private suspend fun tearDownTunnel(): Boolean {
        expectingDown = true
        return try {
            withContext(Dispatchers.IO) {
                runCatching {
                    backend.setState(this@EnclingTunnel, Tunnel.State.DOWN, null)
                }.isSuccess
            }
        } finally {
            expectingDown = false
        }
    }

    private fun cancelLeaseWatchdog() {
        leaseWatchdog?.cancelQuietly()
        leaseWatchdog = null
    }

    private fun startLeaseWatchdog(expiresAtIso8601: String) {
        cancelLeaseWatchdog()
        leaseWatchdog = scope.launch {
            SessionLeaseWatchdog(clock, sleeper).awaitExpiry(expiresAtIso8601) {
                if (_state.value is VpnState.Connected || _state.value is VpnState.Reconnecting) {
                    expireLease()
                }
            }
        }
    }

    /** Safe disconnect when the lease elapses while the app stays active. */
    private suspend fun expireLease() {
        val stopped = tearDownTunnel()
        unregisterNetworkSwitchWatcher()
        clearPersistedSession()
        lastConfig = null
        lastHandshakeEpochMs = 0L
        reconnectInFlight.set(false)
        _state.value = SessionRecovery.stateFor(
            SessionRestorePolicy.CODE_SESSION_EXPIRED,
            stopped
        )
    }

    /**
     * Restores at start-up, after process death, or after a reboot. The persisted
     * lease is evaluated before any running tunnel or handshake is trusted: an
     * expired, missing, or unverifiable lease can never become Connected.
     */
    suspend fun restoreIfRunningOrRecover() {
        val saved = loadPersistedSession()
        val tunnelRunning = withContext(Dispatchers.IO) {
            runCatching { backend.runningTunnelNames.contains(name) }.getOrDefault(false)
        }
        val latestHandshake = if (tunnelRunning) latestHandshakeEpochMs() else 0L

        when (
            val decision = SessionRestorePolicy.decide(
                saved = saved,
                tunnelRunning = tunnelRunning,
                latestHandshakeEpochMs = latestHandshake,
                nowEpochMs = clock()
            )
        ) {
            is RestoreDecision.Idle -> Unit

            is RestoreDecision.Restored -> {
                val stats = withContext(Dispatchers.IO) {
                    runCatching { backend.getStatistics(this@EnclingTunnel) }.getOrNull()
                }
                activeRegion = decision.region
                lastConfig = decision.session
                lastHandshakeEpochMs = decision.handshakeEpochMs
                _state.value = VpnState.Connected(
                    region = decision.region,
                    connectedAtEpochMs = clock(),
                    rxBytes = stats?.totalRx() ?: 0L,
                    txBytes = stats?.totalTx() ?: 0L
                )
                registerNetworkSwitchWatcher()
                startLeaseWatchdog(decision.session.expiresAt)
            }

            is RestoreDecision.Reconnect -> {
                if (VpnService.prepare(context) == null) {
                    connect(decision.region, decision.session)
                }
            }

            is RestoreDecision.RecoveryRequired -> {
                // Clear the stale session bookkeeping first, then stop the tunnel so a
                // running tunnel can never keep forwarding under an expired lease.
                clearPersistedSession()
                lastConfig = null
                lastHandshakeEpochMs = 0L
                unregisterNetworkSwitchWatcher()
                cancelLeaseWatchdog()
                val stopped = if (decision.teardown) tearDownTunnel() else true
                reconnectInFlight.set(false)
                _state.value = SessionRecovery.stateFor(decision.code, stopped)
            }
        }
    }

    /** Latest WireGuard handshake across peers, or 0 when the backend has none. */
    private suspend fun latestHandshakeEpochMs(): Long {
        val stats = withContext(Dispatchers.IO) {
            runCatching { backend.getStatistics(this@EnclingTunnel) }.getOrNull()
        } ?: return 0L
        return stats.peers().maxOfOrNull {
            stats.peer(it)?.latestHandshakeEpochMillis ?: 0L
        } ?: 0L
    }

    suspend fun refreshStats() {
        val current = _state.value
        if (current !is VpnState.Connected) return
        val stats = withContext(Dispatchers.IO) {
            runCatching { backend.getStatistics(this@EnclingTunnel) }.getOrNull()
        } ?: return
        _state.value = current.copy(
            rxBytes = stats.totalRx(),
            txBytes = stats.totalTx()
        )
    }

    fun getLockdownStatus(): LockdownStatus {
        val prepared = VpnService.prepare(context) == null
        val cm = context.getSystemService(Context.CONNECTIVITY_SERVICE) as ConnectivityManager
        val activeNet = cm.activeNetwork
        val caps = activeNet?.let { cm.getNetworkCapabilities(it) }
        val activeVpn = caps?.hasTransport(NetworkCapabilities.TRANSPORT_VPN) == true
        // Android's "Block connections without VPN" cannot be verified solely via NET_CAPABILITY_NOT_VPN;
        // report null unless verified by an active VpnService.isLockdownEnabled() instance.
        return LockdownStatus(
            vpnPrepared = prepared,
            activeVpnTransport = activeVpn,
            lockdownActive = null
        )
    }

    private suspend fun waitForFreshHandshake(minEpochMs: Long, timeoutMs: Long): Long? {
        val deadline = clock() + timeoutMs
        while (clock() < deadline) {
            val stats = withContext(Dispatchers.IO) {
                runCatching { backend.getStatistics(this@EnclingTunnel) }.getOrNull()
            }
            if (stats != null) {
                val latest = stats.peers()
                    .maxOfOrNull { stats.peer(it)?.latestHandshakeEpochMillis ?: 0L } ?: 0L
                if (TunnelConfigBuilder.isFreshHandshake(latest, minEpochMs)) {
                    return latest
                }
            }
            sleeper(HANDSHAKE_POLL_INTERVAL_MS)
        }
        return null
    }

    private fun registerNetworkSwitchWatcher() {
        if (networkCallback != null) return
        val cm = context.getSystemService(Context.CONNECTIVITY_SERVICE) as ConnectivityManager
        // Monitor only physical underlying networks (exclude the VPN itself).
        val req = NetworkRequest.Builder()
            .addCapability(NetworkCapabilities.NET_CAPABILITY_INTERNET)
            .addCapability(NetworkCapabilities.NET_CAPABILITY_NOT_VPN)
            .build()
        val cb = object : ConnectivityManager.NetworkCallback() {
            override fun onLost(network: Network) {
                if (_state.value is VpnState.Connected) {
                    _state.value = VpnState.Reconnecting("Network changed; verifying fresh handshake")
                }
                if (_state.value is VpnState.Reconnecting) {
                    // The replacement network's onAvailable usually fires BEFORE onLost, so
                    // no further onAvailable may arrive; retry against the current network
                    // after a short grace period. attemptReconnect is idempotent (in-flight
                    // guard) and safe to race with onAvailable-triggered attempts.
                    scope.launch {
                        sleeper(RECONNECT_DELAY_MS)
                        attemptReconnect()
                    }
                }
            }

            override fun onAvailable(network: Network) {
                if (_state.value is VpnState.Reconnecting) {
                    attemptReconnect()
                }
            }
        }
        networkCallback = cb
        cm.registerNetworkCallback(req, cb)
    }

    /**
     * Re-bind the WireGuard tunnel on the current physical network and require a fresh
     * handshake. Only runs while the state is Reconnecting and lastConfig is unchanged,
     * so a concurrent disconnect() or connect() always wins. A failed attempt returns to
     * Reconnecting (not Error) so a later network event can retry; the user can always
     * Disconnect explicitly.
     */
    private fun attemptReconnect() {
        if (_state.value !is VpnState.Reconnecting) return
        val cfg = lastConfig ?: return
        if (!reconnectInFlight.compareAndSet(false, true)) return
        scope.launch {
            try {
                if (_state.value !is VpnState.Reconnecting || lastConfig !== cfg) return@launch
                if (TunnelConfigBuilder.isSessionExpired(cfg.expiresAt, clock())) {
                    cancelLeaseWatchdog()
                    unregisterNetworkSwitchWatcher()
                    clearPersistedSession()
                    lastConfig = null
                    lastHandshakeEpochMs = 0L
                    _state.value = SessionRecovery.stateFor(
                        SessionRestorePolicy.CODE_SESSION_EXPIRED,
                        tearDownTunnel()
                    )
                    return@launch
                }
                val kp = getOrCreateKeyPair()
                val parsed = withContext(Dispatchers.IO) {
                    runCatching {
                        Config.parse(
                            TunnelConfigBuilder.buildWireGuardConfig(kp.privateKey.toBase64(), cfg)
                                .byteInputStream()
                        )
                    }.getOrNull()
                }
                if (parsed == null) {
                    _state.value = VpnState.Reconnecting("Tunnel config invalid after network switch")
                    return@launch
                }
                // Re-bind WireGuard sockets on the new physical interface; a freshly parsed
                // config always differs by reference, so GoBackend restarts the tunnel.
                withContext(Dispatchers.IO) {
                    runCatching { backend.setState(this@EnclingTunnel, Tunnel.State.UP, parsed) }
                }
                val fresh = waitForFreshHandshake(lastHandshakeEpochMs, timeoutMs = 10_000)
                if (_state.value !is VpnState.Reconnecting || lastConfig !== cfg) return@launch
                if (fresh != null) {
                    lastHandshakeEpochMs = fresh
                    _state.value = VpnState.Connected(
                        region = activeRegion,
                        connectedAtEpochMs = clock()
                    )
                    startLeaseWatchdog(cfg.expiresAt)
                } else {
                    tearDownTunnel()
                    _state.value = VpnState.Reconnecting("Re-handshake failed; waiting for network")
                }
            } finally {
                reconnectInFlight.set(false)
            }
        }
    }

    private fun unregisterNetworkSwitchWatcher() {
        val cb = networkCallback ?: return
        val cm = context.getSystemService(Context.CONNECTIVITY_SERVICE) as ConnectivityManager
        runCatching { cm.unregisterNetworkCallback(cb) }
        networkCallback = null
    }

    private fun persistActiveSession(region: String, session: SessionConfig) {
        val obj = JSONObject().apply {
            put("region", region)
            put("address", session.address)
            put("dns", session.dns)
            put("peerPublicKey", session.peerPublicKey)
            put("endpoint", session.endpoint)
            put("allowedIps", JSONArray(session.allowedIps))
            put("keepalive", session.keepalive)
            put("expiresAt", session.expiresAt)
        }
        crypto.putEncrypted("active_session", obj.toString())
    }

    private fun loadPersistedSession(): Pair<String, SessionConfig>? {
        val raw = crypto.getDecrypted("active_session") ?: return null
        return runCatching {
            val obj = JSONObject(raw)
            val arr = obj.getJSONArray("allowedIps")
            val allowed = List(arr.length()) { i -> arr.getString(i) }
            obj.getString("region") to SessionConfig(
                address = obj.getString("address"),
                dns = obj.getString("dns"),
                peerPublicKey = obj.getString("peerPublicKey"),
                endpoint = obj.getString("endpoint"),
                allowedIps = allowed,
                keepalive = obj.getInt("keepalive"),
                expiresAt = obj.getString("expiresAt")
            )
        }.getOrNull()
    }

    private fun clearPersistedSession() {
        crypto.remove("active_session")
    }
}
