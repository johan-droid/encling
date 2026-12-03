package app.encling.tunnel

import app.encling.auth.SessionConfig
import kotlinx.coroutines.Job

/**
 * Decides what a persisted VPN session may do at start-up, after process death,
 * after a reboot, or after the backend tunnel was found already running.
 *
 * The persisted lease is the only authority for a Connected state: an expired,
 * missing, or unverifiable lease must never be upgraded into Connected just
 * because a tunnel or a WireGuard handshake exists.
 */
sealed interface RestoreDecision {
    /** Nothing persisted and nothing running: stay Ready. */
    data class Idle(val reason: String) : RestoreDecision

    /** Unexpired lease + running tunnel + recent handshake: may report Connected. */
    data class Restored(
        val region: String,
        val session: SessionConfig,
        val handshakeEpochMs: Long
    ) : RestoreDecision

    /** Unexpired lease that must be re-established (tunnel absent or no usable handshake). */
    data class Reconnect(val region: String, val session: SessionConfig) : RestoreDecision

    /**
     * The saved lease cannot justify a Connected state.
     * @param teardown true when a backend tunnel is running and must be stopped.
     */
    data class RecoveryRequired(
        val code: String,
        val message: String,
        val teardown: Boolean
    ) : RestoreDecision
}

object SessionRestorePolicy {
    /** A handshake older than this is not evidence of a working tunnel. */
    const val MAX_HANDSHAKE_AGE_MS = 180_000L

    const val CODE_SESSION_EXPIRED = "session_expired"
    const val CODE_SESSION_MISSING = "session_missing"

    const val MESSAGE_SESSION_EXPIRED = "VPN session expired; select a region and reconnect"
    const val MESSAGE_SESSION_MISSING = "VPN session state is missing; select a region and reconnect"

    fun decide(
        saved: Pair<String, SessionConfig>?,
        tunnelRunning: Boolean,
        latestHandshakeEpochMs: Long,
        nowEpochMs: Long
    ): RestoreDecision {
        if (saved == null) {
            // No persisted lease: a running tunnel has no verified session behind it.
            return if (tunnelRunning) {
                RecoveryRequired(
                    CODE_SESSION_MISSING,
                    MESSAGE_SESSION_MISSING,
                    teardown = true
                )
            } else {
                Idle("no_persisted_session")
            }
        }

        val (region, session) = saved
        if (TunnelConfigBuilder.isSessionExpired(session.expiresAt, nowEpochMs)) {
            return RecoveryRequired(
                CODE_SESSION_EXPIRED,
                MESSAGE_SESSION_EXPIRED,
                teardown = tunnelRunning
            )
        }

        if (!tunnelRunning) {
            return Reconnect(region, session)
        }

        val handshakeAge = nowEpochMs - latestHandshakeEpochMs
        val handshakeValid = latestHandshakeEpochMs > 0L &&
            handshakeAge in 0..MAX_HANDSHAKE_AGE_MS
        return if (handshakeValid) {
            Restored(region, session, latestHandshakeEpochMs)
        } else {
            Reconnect(region, session)
        }
    }
}

/** Truthful UI states for teardown outcomes; never claims a disconnect that failed. */
object SessionRecovery {
    const val CODE_TEARDOWN_FAILED = "teardown_failed"
    const val MESSAGE_TEARDOWN_FAILED =
        "Tunnel teardown failed; stop Encling or disable the VPN in Android settings"

    fun stateFor(code: String, teardownSucceeded: Boolean): VpnState {
        if (teardownSucceeded) {
            val message = if (code == SessionRestorePolicy.CODE_SESSION_MISSING) {
                SessionRestorePolicy.MESSAGE_SESSION_MISSING
            } else {
                SessionRestorePolicy.MESSAGE_SESSION_EXPIRED
            }
            return VpnState.Error(message, code)
        }
        return VpnState.Error(
            MESSAGE_TEARDOWN_FAILED,
            "${code}_recovery_required"
        )
    }

    fun disconnectState(teardownSucceeded: Boolean): VpnState = if (teardownSucceeded) {
        VpnState.Ready
    } else {
        VpnState.Error(MESSAGE_TEARDOWN_FAILED, CODE_TEARDOWN_FAILED)
    }
}

/**
 * Waits for the persisted lease to expire while the app stays active, then runs
 * [onExpired]. The clock and the suspending sleep are injected so tests never
 * depend on wall-clock timing or real delays.
 */
class SessionLeaseWatchdog(
    private val clock: () -> Long,
    private val sleeper: suspend (Long) -> Unit
) {
    private companion object {
        const val MAX_CHECK_INTERVAL_MS = 30_000L
    }

    suspend fun awaitExpiry(expiresAt: String, onExpired: suspend () -> Unit) {
        while (true) {
            val remaining = TunnelConfigBuilder.sessionRemainingMs(expiresAt, clock())
            if (remaining == null || remaining <= 0L) {
                // Unparseable or elapsed expiry: fail closed instead of holding
                // the tunnel open past the lease.
                onExpired()
                return
            }
            sleeper(minOf(remaining, MAX_CHECK_INTERVAL_MS))
        }
    }
}

/** Handle for the coroutine watching an active lease, cancelled on every teardown. */
internal fun Job?.cancelQuietly() {
    this?.cancel()
}
