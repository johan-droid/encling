package app.encling.ui

import android.app.Activity
import android.content.Intent
import android.net.VpnService
import android.os.Bundle
import androidx.activity.ComponentActivity
import androidx.activity.compose.setContent
import androidx.activity.result.contract.ActivityResultContracts
import androidx.compose.material3.MaterialTheme
import androidx.compose.runtime.*
import androidx.lifecycle.lifecycleScope
import app.encling.auth.ApiClient
import app.encling.auth.ApiException
import app.encling.auth.AuthManager
import app.encling.auth.KeyStoreCrypto
import app.encling.auth.NodeInfo
import app.encling.tunnel.EnclingTunnel
import app.encling.tunnel.VpnState
import kotlinx.coroutines.delay
import kotlinx.coroutines.launch

class MainActivity : ComponentActivity() {
    private lateinit var crypto: KeyStoreCrypto
    private lateinit var auth: AuthManager
    private lateinit var api: ApiClient
    private lateinit var tunnel: EnclingTunnel

    private var pendingConnectAfterConsent: (() -> Unit)? = null

    private val vpnConsentLauncher = registerForActivityResult(
        ActivityResultContracts.StartActivityForResult()
    ) { result ->
        if (result.resultCode == Activity.RESULT_OK) {
            pendingConnectAfterConsent?.invoke()
        }
        pendingConnectAfterConsent = null
    }

    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        crypto = KeyStoreCrypto(applicationContext)
        auth = AuthManager(this, crypto)
        api = ApiClient()
        tunnel = EnclingTunnel(applicationContext, crypto)
        auth.migratePlaintextAccessToken()
        tunnel.setInitialState(auth.isSignedIn())

        lifecycleScope.launch {
            tunnel.restoreIfRunningOrRecover()
        }
        handleOAuthIntent(intent)

        setContent {
            MaterialTheme {
                val vpnState by tunnel.state.collectAsState()
                var disclosureAccepted by remember {
                    mutableStateOf(crypto.getPlain("disclosure_accepted") == "true")
                }
                var nodes by remember { mutableStateOf<List<NodeInfo>>(emptyList()) }
                var selectedNode by remember { mutableStateOf<NodeInfo?>(null) }
                var deviceId by remember { mutableStateOf(auth.getDeviceId()) }

                LaunchedEffect(vpnState) {
                    if (vpnState is VpnState.Ready && nodes.isEmpty()) {
                        withAccessToken { token ->
                            api.listNodes(token).onSuccess { list ->
                                nodes = list
                                if (selectedNode == null) {
                                    selectedNode = list.firstOrNull { it.healthy }
                                }
                            }
                        }
                    }
                    while (vpnState is VpnState.Connected) {
                        delay(2_000)
                        tunnel.refreshStats()
                    }
                }

                EnclingRootScreen(
                    vpnState = vpnState,
                    disclosureAccepted = disclosureAccepted,
                    nodes = nodes,
                    selectedNode = selectedNode,
                    deviceId = deviceId,
                    onAcceptDisclosure = {
                        crypto.putPlain("disclosure_accepted", "true")
                        disclosureAccepted = true
                    },
                    onSignIn = { provider, invite ->
                        auth.startOAuth(provider, invite)
                    },
                    onSelectNode = { selectedNode = it },
                    onRefreshNodes = {
                        lifecycleScope.launch {
                            withAccessToken { token ->
                                api.listNodes(token).onSuccess { nodes = it }
                            }
                        }
                    },
                    onConnect = {
                        val node = selectedNode ?: return@EnclingRootScreen
                        val startConnect = {
                            lifecycleScope.launch {
                                connectToNode(node) { newDeviceId -> deviceId = newDeviceId }
                            }
                            Unit
                        }
                        val prepIntent = VpnService.prepare(this)
                        if (prepIntent != null) {
                            pendingConnectAfterConsent = startConnect
                            vpnConsentLauncher.launch(prepIntent)
                        } else {
                            startConnect()
                        }
                    },
                    onDisconnect = {
                        lifecycleScope.launch { tunnel.disconnect() }
                    },
                    onRemoveDevice = {
                        val id = deviceId ?: return@EnclingRootScreen
                        lifecycleScope.launch {
                            withAccessToken { token ->
                                api.deleteDevice(token, id).onSuccess {
                                    crypto.remove("device_id")
                                    deviceId = null
                                }
                            }
                        }
                    },
                    onSignOut = {
                        lifecycleScope.launch {
                            tunnel.disconnect()
                            // Best-effort server-side device removal so the device record is
                            // not orphaned when signOut() destroys the local device key.
                            val devId = auth.getDeviceId()
                            val token = auth.getAccessToken()
                            if (devId != null && token != null) {
                                runCatching { api.deleteDevice(token, devId) }
                            }
                            auth.signOut()
                            tunnel.setInitialState(false)
                        }
                    }
                )
            }
        }
    }

    override fun onNewIntent(intent: Intent) {
        super.onNewIntent(intent)
        handleOAuthIntent(intent)
    }

    private fun handleOAuthIntent(intent: Intent?) {
        val data = intent?.data ?: return
        // Match the exact registered (scheme, host) pairs; matching host alone accepted
        // spoofed callbacks such as evil://encling.app/auth/callback.
        if (AuthManager.isAuthCallback(data.scheme, data.host)) {
            lifecycleScope.launch {
                auth.handleCallback(data, api)
                    .onSuccess { tunnel.setInitialState(true) }
                    .onFailure { err ->
                        tunnel.reportError(err.message ?: "Sign-in failed")
                    }
            }
        }
    }

    private suspend fun <T> withAccessToken(block: suspend (String) -> Result<T>): Result<T> {
        val token = auth.getAccessToken() ?: run {
            // Access token missing (cleared store or legacy install): try one refresh
            // instead of failing every API call until the user re-signs-in.
            auth.refreshSession(api).getOrElse { err ->
                if (err is ApiException && (err.code == "invalid_refresh" || err.code == "account_suspended")) {
                    tunnel.setInitialState(false)
                }
                return Result.failure(err)
            }
        }
        val first = block(token)
        val err = first.exceptionOrNull()
        if (err is ApiException && err.code == "token_expired") {
            val refreshed = auth.refreshSession(api).getOrElse {
                if (it is ApiException && (it.code == "invalid_refresh" || it.code == "account_suspended")) {
                    tunnel.setInitialState(false)
                }
                return Result.failure(it)
            }
            return block(refreshed)
        }
        if (err is ApiException && err.code == "account_suspended") {
            auth.signOut()
            tunnel.setInitialState(false)
        }
        return first
    }

    private suspend fun connectToNode(node: NodeInfo, onDeviceRegistered: (String) -> Unit) {
        // Resolve the device key BEFORE reading device_id: if the stored key was lost or
        // corrupted, getOrCreateKeyPair() regenerates it and clears the stale device_id, so
        // the registered public key always matches the key that signs the tunnel.
        val keyPair = tunnel.getOrCreateKeyPair()
        var devId = auth.getDeviceId()?.takeIf { it.isNotBlank() }
        if (devId == null) {
            val pubKey = keyPair.publicKey.toBase64()
            val regResult = withAccessToken { token -> api.registerDevice(token, pubKey) }
            devId = regResult.getOrElse { err ->
                val code = (err as? ApiException)?.code
                tunnel.reportError(err.message ?: "Device registration failed", code)
                return
            }
            auth.setDeviceId(devId)
            onDeviceRegistered(devId)
        }

        val session = withAccessToken { token ->
            api.createSession(token, devId, node.id)
        }.getOrElse { err ->
            val code = (err as? ApiException)?.code
            tunnel.reportError(err.message ?: "Failed to create VPN session", code)
            return
        }

        tunnel.connect(node.region, session)
    }
}
