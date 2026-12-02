package app.encling.tunnel

sealed class VpnState {
    data object SignedOut : VpnState()
    data object Ready : VpnState()
    data class Connecting(val region: String) : VpnState()
    data class Connected(
        val region: String,
        val connectedAtEpochMs: Long,
        val rxBytes: Long = 0,
        val txBytes: Long = 0
    ) : VpnState()
    data class Reconnecting(val reason: String) : VpnState()
    data class Error(val message: String, val code: String? = null) : VpnState()
}
