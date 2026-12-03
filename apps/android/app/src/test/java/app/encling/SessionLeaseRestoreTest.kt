package app.encling

import app.encling.auth.SessionConfig
import app.encling.tunnel.RestoreDecision
import app.encling.tunnel.SessionLeaseWatchdog
import app.encling.tunnel.SessionRecovery
import app.encling.tunnel.SessionRestorePolicy
import app.encling.tunnel.VpnState
import kotlinx.coroutines.runBlocking
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test

class SessionLeaseRestoreTest {
    private val now = 1_700_000_000_000L
    private val recentHandshake = now - 10_000L
    private val staleHandshake = now - SessionRestorePolicy.MAX_HANDSHAKE_AGE_MS - 1_000L

    private fun session(expiresAt: String) = SessionConfig(
        address = "10.8.0.12/32",
        dns = "10.8.0.1",
        peerPublicKey = "BBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBB=",
        endpoint = "198.51.100.10:51820",
        allowedIps = listOf("0.0.0.0/0", "::/0"),
        keepalive = 25,
        expiresAt = expiresAt
    )

    private fun futureExpiry(offsetMs: Long = 3_600_000L): String =
        java.time.Instant.ofEpochMilli(now + offsetMs).toString()

    private fun pastExpiry(offsetMs: Long = 60_000L): String =
        java.time.Instant.ofEpochMilli(now - offsetMs).toString()

    private fun saved(expiresAt: String) = "ap-mumbai" to session(expiresAt)

    private fun assertNotConnected(decision: RestoreDecision) {
        assertFalse(
            "a decision must never claim a live tunnel: $decision",
            decision is RestoreDecision.Restored
        )
        assertFalse(decision is RestoreDecision.Reconnect)
    }

    @Test
    fun noPersistedLeaseAndNoRunningTunnelStaysReady() {
        val decision = SessionRestorePolicy.decide(
            saved = null,
            tunnelRunning = false,
            latestHandshakeEpochMs = 0L,
            nowEpochMs = now
        )
        assertEquals(RestoreDecision.Idle("no_persisted_session"), decision)
    }

    // 1. Running tunnel + expired lease + stale handshake must not report Connected.
    @Test
    fun expiredLeaseWithStaleHandshakeNeverRestoresConnected() {
        val decision = SessionRestorePolicy.decide(
            saved = saved(pastExpiry()),
            tunnelRunning = true,
            latestHandshakeEpochMs = staleHandshake,
            nowEpochMs = now
        )
        assertNotConnected(decision)
        assertTrue(decision is RestoreDecision.RecoveryRequired)
        decision as RestoreDecision.RecoveryRequired
        assertEquals(SessionRestorePolicy.CODE_SESSION_EXPIRED, decision.code)
        assertTrue("running tunnel must be torn down", decision.teardown)
    }

    // 2. Running tunnel + expired lease + recent handshake must not report Connected.
    @Test
    fun expiredLeaseWithRecentHandshakeNeverRestoresConnected() {
        val decision = SessionRestorePolicy.decide(
            saved = saved(pastExpiry()),
            tunnelRunning = true,
            latestHandshakeEpochMs = recentHandshake,
            nowEpochMs = now
        )
        assertNotConnected(decision)
        assertTrue(decision is RestoreDecision.RecoveryRequired)
    }

    // 3. Running tunnel + unexpired lease + valid handshake may restore Connected.
    @Test
    fun unexpiredLeaseWithValidHandshakeRestoresConnected() {
        val decision = SessionRestorePolicy.decide(
            saved = saved(futureExpiry()),
            tunnelRunning = true,
            latestHandshakeEpochMs = recentHandshake,
            nowEpochMs = now
        )
        assertTrue(decision is RestoreDecision.Restored)
        decision as RestoreDecision.Restored
        assertEquals("ap-mumbai", decision.region)
        assertEquals(recentHandshake, decision.handshakeEpochMs)
    }

    @Test
    fun handshakeExactlyAtFreshnessBoundaryStillRestores() {
        val decision = SessionRestorePolicy.decide(
            saved = saved(futureExpiry()),
            tunnelRunning = true,
            latestHandshakeEpochMs = now - SessionRestorePolicy.MAX_HANDSHAKE_AGE_MS,
            nowEpochMs = now
        )
        assertTrue(decision is RestoreDecision.Restored)
    }

    @Test
    fun staleHandshakeWithUnexpiredLeaseReconnectsInsteadOfClaimingConnected() {
        val decision = SessionRestorePolicy.decide(
            saved = saved(futureExpiry()),
            tunnelRunning = true,
            latestHandshakeEpochMs = staleHandshake,
            nowEpochMs = now
        )
        assertTrue(decision is RestoreDecision.Reconnect)
    }

    @Test
    fun missingHandshakeWithUnexpiredLeaseReconnects() {
        val decision = SessionRestorePolicy.decide(
            saved = saved(futureExpiry()),
            tunnelRunning = true,
            latestHandshakeEpochMs = 0L,
            nowEpochMs = now
        )
        assertTrue(decision is RestoreDecision.Reconnect)
    }

    // 4 + 7. Backend tunnel absent + expired lease clears stale state on restart.
    @Test
    fun absentTunnelWithExpiredLeaseClearsStaleState() {
        val decision = SessionRestorePolicy.decide(
            saved = saved(pastExpiry()),
            tunnelRunning = false,
            latestHandshakeEpochMs = 0L,
            nowEpochMs = now
        )
        assertNotConnected(decision)
        assertTrue(decision is RestoreDecision.RecoveryRequired)
        decision as RestoreDecision.RecoveryRequired
        assertFalse("nothing is running to tear down", decision.teardown)
    }

    // 5. Malformed persisted expiry fails closed.
    @Test
    fun malformedPersistedExpiryFailsClosed() {
        val decision = SessionRestorePolicy.decide(
            saved = saved("not-a-date"),
            tunnelRunning = true,
            latestHandshakeEpochMs = recentHandshake,
            nowEpochMs = now
        )
        assertNotConnected(decision)
        assertTrue(decision is RestoreDecision.RecoveryRequired)
    }

    // 6. Missing lease fails closed while a tunnel is running.
    @Test
    fun missingLeaseWithRunningTunnelFailsClosed() {
        val decision = SessionRestorePolicy.decide(
            saved = null,
            tunnelRunning = true,
            latestHandshakeEpochMs = recentHandshake,
            nowEpochMs = now
        )
        assertNotConnected(decision)
        assertTrue(decision is RestoreDecision.RecoveryRequired)
        decision as RestoreDecision.RecoveryRequired
        assertEquals(SessionRestorePolicy.CODE_SESSION_MISSING, decision.code)
        assertTrue(decision.teardown)
    }

    // 8. Lease expiry while the app stays active triggers a safe disconnect.
    @Test
    fun activeLeaseWatchdogTriggersSafeDisconnectWhenLeaseExpires() = runBlocking {
        var fakeNow = now
        var expiredCalls = 0
        var expiredAt = 0L
        val expiry = java.time.Instant.ofEpochMilli(now + 60_000L).toString()

        val watchdog = SessionLeaseWatchdog(
            clock = { fakeNow },
            sleeper = { requestedMs -> fakeNow += requestedMs }
        )

        watchdog.awaitExpiry(expiry) {
            expiredCalls++
            expiredAt = fakeNow
        }

        assertEquals("expiry must fire exactly once", 1, expiredCalls)
        assertTrue("expiry must not fire before the lease ends", expiredAt >= now + 60_000L)
        assertEquals("no busy-looping past the lease", now + 60_000L, expiredAt)
    }

    @Test
    fun activeLeaseWatchdogFailsClosedWhenExpiryCannotBeParsed() = runBlocking {
        var fakeNow = now
        var expiredCalls = 0
        val watchdog = SessionLeaseWatchdog(clock = { fakeNow }, sleeper = { })

        watchdog.awaitExpiry("garbage") {
            expiredCalls++
            fakeNow += 1
        }

        assertEquals(1, expiredCalls)
        assertEquals("unparseable expiry must not wait", now, fakeNow)
    }

    // 9. A failed backend teardown leaves a truthful recovery state, not "Disconnected".
    @Test
    fun teardownFailureIsReportedTruthfully() {
        val failed = SessionRecovery.stateFor(SessionRestorePolicy.CODE_SESSION_EXPIRED, false)
        assertTrue(failed is VpnState.Error)
        failed as VpnState.Error
        assertEquals(
            "${SessionRestorePolicy.CODE_SESSION_EXPIRED}_recovery_required",
            failed.code
        )
        assertTrue(failed.message.contains("could not be stopped") || failed.message.contains("teardown"))

        val disconnectFailed = SessionRecovery.disconnectState(false)
        assertTrue("failed teardown must not report Ready", disconnectFailed is VpnState.Error)
        assertTrue(SessionRecovery.disconnectState(true) is VpnState.Ready)

        val ok = SessionRecovery.stateFor(SessionRestorePolicy.CODE_SESSION_EXPIRED, true)
        assertTrue(ok is VpnState.Error)
        assertEquals(SessionRestorePolicy.CODE_SESSION_EXPIRED, (ok as VpnState.Error).code)
    }
}
