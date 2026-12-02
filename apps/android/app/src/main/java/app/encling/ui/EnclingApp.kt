package app.encling.ui

import android.content.Intent
import android.provider.Settings
import androidx.compose.foundation.clickable
import androidx.compose.foundation.layout.*
import androidx.compose.foundation.lazy.LazyColumn
import androidx.compose.foundation.lazy.items
import androidx.compose.material3.*
import androidx.compose.runtime.*
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.unit.dp
import app.encling.auth.NodeInfo
import app.encling.tunnel.VpnState

enum class TabScreen { Home, Regions, Account, Settings }

@Composable
fun EnclingRootScreen(
    vpnState: VpnState,
    disclosureAccepted: Boolean,
    nodes: List<NodeInfo>,
    selectedNode: NodeInfo?,
    deviceId: String?,
    onAcceptDisclosure: () -> Unit,
    onSignIn: (provider: String, invite: String) -> Unit,
    onSelectNode: (NodeInfo) -> Unit,
    onRefreshNodes: () -> Unit,
    onConnect: () -> Unit,
    onDisconnect: () -> Unit,
    onRemoveDevice: () -> Unit,
    onSignOut: () -> Unit
) {
    if (vpnState is VpnState.SignedOut) {
        SignInScreen(onSignIn = onSignIn)
        return
    }

    if (!disclosureAccepted) {
        VpnDisclosureScreen(onAccept = onAcceptDisclosure)
        return
    }

    var activeTab by remember { mutableStateOf(TabScreen.Home) }

    Scaffold(
        bottomBar = {
            NavigationBar {
                TabScreen.entries.forEach { tab ->
                    NavigationBarItem(
                        selected = activeTab == tab,
                        onClick = { activeTab = tab },
                        icon = { Text(tab.name.take(1)) },
                        label = { Text(tab.name) }
                    )
                }
            }
        }
    ) { padding ->
        Box(modifier = Modifier.padding(padding).fillMaxSize().padding(16.dp)) {
            when (activeTab) {
                TabScreen.Home -> HomeScreen(
                    vpnState = vpnState,
                    selectedNode = selectedNode,
                    onConnect = onConnect,
                    onDisconnect = onDisconnect
                )
                TabScreen.Regions -> RegionsScreen(
                    nodes = nodes,
                    selectedNode = selectedNode,
                    onRefresh = onRefreshNodes,
                    onSelect = {
                        onSelectNode(it)
                        activeTab = TabScreen.Home
                    }
                )
                TabScreen.Account -> AccountScreen(
                    deviceId = deviceId,
                    onRemoveDevice = onRemoveDevice,
                    onSignOut = onSignOut
                )
                TabScreen.Settings -> SettingsScreen()
            }
        }
    }
}

@Composable
private fun SignInScreen(onSignIn: (String, String) -> Unit) {
    var invite by remember { mutableStateOf("") }
    Column(
        modifier = Modifier.fillMaxSize().padding(24.dp),
        verticalArrangement = Arrangement.Center,
        horizontalAlignment = Alignment.CenterHorizontally
    ) {
        Text("Encling", style = MaterialTheme.typography.headlineLarge)
        Spacer(Modifier.height(8.dp))
        Text("Free WireGuard VPN", style = MaterialTheme.typography.bodyMedium)
        Spacer(Modifier.height(24.dp))
        OutlinedTextField(
            value = invite,
            onValueChange = { invite = it },
            label = { Text("Invite code (required for new accounts)") },
            singleLine = true,
            modifier = Modifier.fillMaxWidth()
        )
        Spacer(Modifier.height(16.dp))
        Button(onClick = { onSignIn("google", invite) }, modifier = Modifier.fillMaxWidth()) {
            Text("Sign in with Google")
        }
        Spacer(Modifier.height(8.dp))
        OutlinedButton(onClick = { onSignIn("github", invite) }, modifier = Modifier.fillMaxWidth()) {
            Text("Sign in with GitHub")
        }
    }
}

@Composable
private fun VpnDisclosureScreen(onAccept: () -> Unit) {
    Column(
        modifier = Modifier.fillMaxSize().padding(24.dp),
        verticalArrangement = Arrangement.Center
    ) {
        Text("VPN Connection Disclosure", style = MaterialTheme.typography.headlineSmall)
        Spacer(Modifier.height(12.dp))
        Text(
            "Encling uses Android VpnService to create an encrypted WireGuard tunnel to your chosen exit node. " +
                "Your device generates keys locally; only your public key is registered. " +
                "We track monthly byte totals for free-tier quota enforcement and do not log visited sites or DNS queries."
        )
        Spacer(Modifier.height(24.dp))
        Button(onClick = onAccept, modifier = Modifier.fillMaxWidth()) {
            Text("Accept and Continue")
        }
    }
}

@Composable
private fun HomeScreen(
    vpnState: VpnState,
    selectedNode: NodeInfo?,
    onConnect: () -> Unit,
    onDisconnect: () -> Unit
) {
    Column(
        modifier = Modifier.fillMaxSize(),
        verticalArrangement = Arrangement.Center,
        horizontalAlignment = Alignment.CenterHorizontally
    ) {
        Text("Region: ${selectedNode?.region ?: "Select a region"}", style = MaterialTheme.typography.titleMedium)
        Spacer(Modifier.height(16.dp))
        when (vpnState) {
            is VpnState.Ready -> Button(onClick = onConnect) { Text("Connect") }
            is VpnState.Connecting -> {
                CircularProgressIndicator()
                Spacer(Modifier.height(12.dp))
                Text("Connecting to ${vpnState.region}...")
                Spacer(Modifier.height(12.dp))
                OutlinedButton(onClick = onDisconnect) { Text("Cancel") }
            }
            is VpnState.Connected -> {
                Text("Connected to ${vpnState.region}", style = MaterialTheme.typography.titleLarge)
                Spacer(Modifier.height(8.dp))
                Text("RX: ${vpnState.rxBytes} B  |  TX: ${vpnState.txBytes} B")
                Spacer(Modifier.height(16.dp))
                Button(onClick = onDisconnect) { Text("Disconnect") }
            }
            is VpnState.Reconnecting -> {
                Text("Reconnecting — traffic blocked", color = MaterialTheme.colorScheme.error)
                Text(vpnState.reason)
                Spacer(Modifier.height(12.dp))
                OutlinedButton(onClick = onDisconnect) { Text("Disconnect") }
            }
            is VpnState.Error -> {
                Text("Error: ${vpnState.message}", color = MaterialTheme.colorScheme.error)
                Spacer(Modifier.height(12.dp))
                Button(onClick = onConnect) { Text("Retry") }
            }
            is VpnState.SignedOut -> Unit
        }
    }
}

@Composable
private fun RegionsScreen(
    nodes: List<NodeInfo>,
    selectedNode: NodeInfo?,
    onRefresh: () -> Unit,
    onSelect: (NodeInfo) -> Unit
) {
    Column(modifier = Modifier.fillMaxSize()) {
        Row(
            modifier = Modifier.fillMaxWidth(),
            horizontalArrangement = Arrangement.SpaceBetween,
            verticalAlignment = Alignment.CenterVertically
        ) {
            Text("Regions", style = MaterialTheme.typography.titleLarge)
            TextButton(onClick = onRefresh) { Text("Refresh") }
        }
        LazyColumn {
            items(nodes) { node ->
                ListItem(
                    headlineContent = { Text(node.region) },
                    supportingContent = {
                        Text("Load: ${(node.load * 100).toInt()}% • ${if (node.healthy) "Healthy" else "Unavailable"}")
                    },
                    trailingContent = {
                        if (selectedNode?.id == node.id) Text("Selected")
                    },
                    modifier = Modifier.clickable(enabled = node.healthy) { onSelect(node) }
                )
            }
        }
    }
}

@Composable
private fun AccountScreen(
    deviceId: String?,
    onRemoveDevice: () -> Unit,
    onSignOut: () -> Unit
) {
    Column(modifier = Modifier.fillMaxSize()) {
        Text("Account", style = MaterialTheme.typography.titleLarge)
        Spacer(Modifier.height(16.dp))
        Text("Registered Device: ${deviceId ?: "Not registered yet"}")
        Spacer(Modifier.height(16.dp))
        if (deviceId != null) {
            OutlinedButton(onClick = onRemoveDevice) { Text("Remove This Device") }
            Spacer(Modifier.height(8.dp))
        }
        Button(onClick = onSignOut) { Text("Sign Out") }
    }
}

@Composable
private fun SettingsScreen() {
    val context = LocalContext.current
    Column(modifier = Modifier.fillMaxSize()) {
        Text("Settings & Kill Switch", style = MaterialTheme.typography.titleLarge)
        Spacer(Modifier.height(12.dp))
        Text(
            "To enable a strict kill switch on Android, open system VPN settings, " +
                "select Encling, and enable 'Always-on VPN' and 'Block connections without VPN'."
        )
        Spacer(Modifier.height(16.dp))
        Button(onClick = {
            context.startActivity(Intent(Settings.ACTION_VPN_SETTINGS))
        }) {
            Text("Open Android VPN Settings")
        }
    }
}
