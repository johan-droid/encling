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
        val expiry = runCatching { Instant.parse(expiresAtIso8601).toEpochMilli() }.getOrNull()
            ?: return true
        return nowEpochMs >= expiry
    }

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
    private val crypto: KeyStoreCrypto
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

    private companion object {
        // Grace period after onLost before probing the (possibly already-active) new network.
        const val RECONNECT_DELAY_MS = 500L
    }

    override fun getName(): String = "encling"

    override fun onStateChange(newState: Tunnel.State) {
        if (newState == Tunnel.State.DOWN && _state.value is VpnState.Connected) {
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
        if (TunnelConfigBuilder.isSessionExpired(session.expiresAt, System.currentTimeMillis())) {
            _state.value = VpnState.Error("VPN session expired; select a region and reconnect", "session_expired")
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
            withContext(Dispatchers.IO) {
                runCatching { backend.setState(this@EnclingTunnel, Tunnel.State.DOWN, null) }
            }
            _state.value = VpnState.Error("WireGuard handshake timed out")
            return
        }

        lastHandshakeEpochMs = freshHandshake
        registerNetworkSwitchWatcher()
        _state.value = VpnState.Connected(
            region = region,
            connectedAtEpochMs = System.currentTimeMillis()
        )
    }

    suspend fun disconnect() {
        expectingDown = true
        try {
            unregisterNetworkSwitchWatcher()
            clearPersistedSession()
            lastConfig = null
            lastHandshakeEpochMs = 0L
            withContext(Dispatchers.IO) {
                runCatching { backend.setState(this@EnclingTunnel, Tunnel.State.DOWN, null) }
            }
        } finally {
            expectingDown = false
        }
        _state.value = VpnState.Ready
    }

    suspend fun restoreIfRunningOrRecover() {
        val running = withContext(Dispatchers.IO) {
            runCatching { backend.runningTunnelNames }.getOrDefault(emptySet())
        }
        val saved = loadPersistedSession()
        if (running.contains(name)) {
            val stats = withContext(Dispatchers.IO) {
                runCatching { backend.getStatistics(this@EnclingTunnel) }.getOrNull()
            }
            val latest = stats?.peers()?.maxOfOrNull { stats.peer(it)?.latestHandshakeEpochMillis ?: 0L } ?: 0L
            if (latest > 0L) {
                lastHandshakeEpochMs = latest
                activeRegion = saved?.first ?: activeRegion
                lastConfig = saved?.second ?: lastConfig
                registerNetworkSwitchWatcher()
                _state.value = VpnState.Connected(
                    region = activeRegion,
                    connectedAtEpochMs = System.currentTimeMillis(),
                    rxBytes = stats?.totalRx() ?: 0L,
                    txBytes = stats?.totalTx() ?: 0L
                )
                return
            }
        }

        if (saved != null) {
            if (TunnelConfigBuilder.isSessionExpired(saved.second.expiresAt, System.currentTimeMillis())) {
                // Never silently re-establish an expired lease (fail closed).
                clearPersistedSession()
                lastConfig = null
            } else if (VpnService.prepare(context) == null) {
                connect(saved.first, saved.second)
            }
        }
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
        val deadline = System.currentTimeMillis() + timeoutMs
        while (System.currentTimeMillis() < deadline) {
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
            delay(400)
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
                        delay(RECONNECT_DELAY_MS)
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
                if (TunnelConfigBuilder.isSessionExpired(cfg.expiresAt, System.currentTimeMillis())) {
                    lastConfig = null
                    clearPersistedSession()
                    unregisterNetworkSwitchWatcher()
                    _state.value = VpnState.Ready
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
                        connectedAtEpochMs = System.currentTimeMillis()
                    )
                } else {
                    withContext(Dispatchers.IO) {
                        runCatching { backend.setState(this@EnclingTunnel, Tunnel.State.DOWN, null) }
                    }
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
