package app.encling.tunnel

import android.content.Context
import android.net.ConnectivityManager
import android.net.Network
import android.net.NetworkCapabilities
import android.net.NetworkRequest
import app.encling.auth.KeyStoreCrypto
import app.encling.auth.SessionConfig
import com.wireguard.android.backend.GoBackend
import com.wireguard.android.backend.Tunnel
import com.wireguard.config.Config
import com.wireguard.crypto.KeyPair
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.delay
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.withContext

class EnclingTunnel(
    private val context: Context,
    private val crypto: KeyStoreCrypto
) : Tunnel {

    // One GoBackend instance per app process.
    private val backend: GoBackend by lazy { GoBackend(context.applicationContext) }
    private val _state = MutableStateFlow<VpnState>(VpnState.SignedOut)
    val state: StateFlow<VpnState> = _state

    private var activeRegion: String = ""
    private var lastConfig: SessionConfig? = null
    private var networkCallback: ConnectivityManager.NetworkCallback? = null

    override fun getName(): String = "encling"

    override fun onStateChange(newState: Tunnel.State) {
        if (newState == Tunnel.State.DOWN && _state.value is VpnState.Connected) {
            _state.value = VpnState.Ready
        }
    }

    fun setInitialState(signedIn: Boolean) {
        _state.value = if (signedIn) VpnState.Ready else VpnState.SignedOut
    }

    fun getOrCreateKeyPair(): KeyPair {
        val existingPriv = crypto.getDecrypted("wg_private_key")
        if (existingPriv != null) {
            return KeyPair(com.wireguard.crypto.Key.fromBase64(existingPriv))
        }
        val kp = KeyPair()
        crypto.putEncrypted("wg_private_key", kp.privateKey.toBase64())
        return kp
    }

    suspend fun connect(region: String, session: SessionConfig) {
        activeRegion = region
        lastConfig = session
        _state.value = VpnState.Connecting(region)

        val kp = getOrCreateKeyPair()
        val configText = buildString {
            appendLine("[Interface]")
            appendLine("PrivateKey = ${kp.privateKey.toBase64()}")
            appendLine("Address = ${session.address}")
            appendLine("DNS = ${session.dns}")
            appendLine()
            appendLine("[Peer]")
            appendLine("PublicKey = ${session.peerPublicKey}")
            appendLine("Endpoint = ${session.endpoint}")
            appendLine("AllowedIPs = ${session.allowedIps.joinToString(", ")}")
            appendLine("PersistentKeepalive = ${session.keepalive}")
        }

        val parsed = withContext(Dispatchers.IO) {
            Config.parse(configText.byteInputStream())
        }

        withContext(Dispatchers.IO) {
            backend.setState(this@EnclingTunnel, Tunnel.State.UP, parsed)
        }

        // State UP does not prove the server answered: wait for a handshake.
        val handshakeOk = waitForHandshake(timeoutMs = 10_000)
        if (!handshakeOk) {
            withContext(Dispatchers.IO) {
                runCatching { backend.setState(this@EnclingTunnel, Tunnel.State.DOWN, null) }
            }
            _state.value = VpnState.Error("WireGuard handshake timed out")
            return
        }

        registerNetworkSwitchWatcher()
        _state.value = VpnState.Connected(
            region = region,
            connectedAtEpochMs = System.currentTimeMillis()
        )
    }

    suspend fun disconnect() {
        unregisterNetworkSwitchWatcher()
        withContext(Dispatchers.IO) {
            runCatching { backend.setState(this@EnclingTunnel, Tunnel.State.DOWN, null) }
        }
        _state.value = VpnState.Ready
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

    private suspend fun waitForHandshake(timeoutMs: Long): Boolean {
        val deadline = System.currentTimeMillis() + timeoutMs
        while (System.currentTimeMillis() < deadline) {
            val stats = withContext(Dispatchers.IO) {
                runCatching { backend.getStatistics(this@EnclingTunnel) }.getOrNull()
            }
            if (stats != null && stats.peers().any { (stats.peer(it)?.latestHandshakeEpochMillis ?: 0L) > 0L }) {
                return true
            }
            delay(400)
        }
        return false
    }

    private fun registerNetworkSwitchWatcher() {
        if (networkCallback != null) return
        val cm = context.getSystemService(Context.CONNECTIVITY_SERVICE) as ConnectivityManager
        val req = NetworkRequest.Builder()
            .addCapability(NetworkCapabilities.NET_CAPABILITY_INTERNET)
            .build()
        val cb = object : ConnectivityManager.NetworkCallback() {
            override fun onLost(network: Network) {
                if (_state.value is VpnState.Connected) {
                    _state.value = VpnState.Reconnecting("Network changed; traffic blocked")
                }
            }

            override fun onAvailable(network: Network) {
                if (_state.value is VpnState.Reconnecting && lastConfig != null) {
                    _state.value = VpnState.Connected(
                        region = activeRegion,
                        connectedAtEpochMs = System.currentTimeMillis()
                    )
                }
            }
        }
        networkCallback = cb
        cm.registerNetworkCallback(req, cb)
    }

    private fun unregisterNetworkSwitchWatcher() {
        val cb = networkCallback ?: return
        val cm = context.getSystemService(Context.CONNECTIVITY_SERVICE) as ConnectivityManager
        runCatching { cm.unregisterNetworkCallback(cb) }
        networkCallback = null
    }
}
