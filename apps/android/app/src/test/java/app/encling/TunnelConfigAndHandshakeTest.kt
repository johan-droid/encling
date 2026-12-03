package app.encling

import app.encling.auth.SessionConfig
import app.encling.tunnel.TunnelConfigBuilder
import org.junit.Assert.*
import org.junit.Test

class TunnelConfigAndHandshakeTest {
    @Test
    fun buildWireGuardConfig_capturesIPv6AndSingleDnsWithoutHooks() {
        val session = SessionConfig(
            address = "10.8.0.12/32",
            dns = "10.8.0.1",
            peerPublicKey = "BBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBB=",
            endpoint = "198.51.100.10:51820",
            allowedIps = listOf("0.0.0.0/0", "::/0"),
            keepalive = 25,
            expiresAt = "2026-12-03T00:00:00Z"
        )
        val conf = TunnelConfigBuilder.buildWireGuardConfig(
            "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=",
            session
        )

        assertTrue(conf.contains("Address = 10.8.0.12/32, fd00:10:8::12/128"))
        assertTrue(conf.contains("DNS = 10.8.0.1"))
        assertTrue(conf.contains("AllowedIPs = 0.0.0.0/0, ::/0"))
        assertFalse(conf.contains("PostUp"))
        assertFalse(conf.contains("PreUp"))
    }

    @Test
    fun isFreshHandshake_requiresStrictlyNewerPositiveTimestamp() {
        assertFalse(TunnelConfigBuilder.isFreshHandshake(0L, 0L))
        assertFalse(TunnelConfigBuilder.isFreshHandshake(1000L, 1000L))
        assertFalse(TunnelConfigBuilder.isFreshHandshake(900L, 1000L))
        assertTrue(TunnelConfigBuilder.isFreshHandshake(1001L, 1000L))
    }

    // Regression: the API returns `dns` as an array; every server (IPv4 + IPv6) must
    // survive parsing and reach the WireGuard config instead of being truncated to the
    // first entry (ApiClient.createSession previously called getString(0) only).

    @Test
    fun formatDnsServers_preservesIpv4AndIpv6_trims_dedupes_andSkipsBlanks() {
        assertEquals(
            "10.8.0.1, fd00:10:8::1",
            SessionConfig.formatDnsServers(listOf(" 10.8.0.1 ", "", "fd00:10:8::1", "10.8.0.1"))
        )
        assertEquals("10.8.0.1", SessionConfig.formatDnsServers(listOf("10.8.0.1")))
        assertEquals("", SessionConfig.formatDnsServers(emptyList()))
    }

    @Test
    fun buildWireGuardConfig_keepsAllDnsServersIncludingIPv6() {
        val session = SessionConfig(
            address = "10.8.0.12/32",
            dns = SessionConfig.formatDnsServers(listOf("10.8.0.1", "fd00:10:8::1")),
            peerPublicKey = "BBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBB=",
            endpoint = "198.51.100.10:51820",
            allowedIps = listOf("0.0.0.0/0", "::/0"),
            keepalive = 25,
            expiresAt = "2026-12-03T00:00:00Z"
        )
        val conf = TunnelConfigBuilder.buildWireGuardConfig(
            "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=",
            session
        )
        assertTrue(conf.contains("DNS = 10.8.0.1, fd00:10:8::1"))
    }

    @Test
    fun buildWireGuardConfig_omitsDnsLineWhenNoServers() {
        val session = SessionConfig(
            address = "10.8.0.12/32",
            dns = SessionConfig.formatDnsServers(emptyList()),
            peerPublicKey = "BBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBB=",
            endpoint = "198.51.100.10:51820",
            allowedIps = listOf("0.0.0.0/0"),
            keepalive = 25,
            expiresAt = "2026-12-03T00:00:00Z"
        )
        val conf = TunnelConfigBuilder.buildWireGuardConfig(
            "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=",
            session
        )
        assertFalse(conf.contains("DNS"))
    }

    // Regression: persisted sessions were restored/reconnected without any expiresAt
    // check, silently re-establishing expired leases at boot or after network changes.

    @Test
    fun isSessionExpired_isTrueForPastPresentAndUnparseableExpiry() {
        // 1_700_000_000_000 ms epoch == 2023-11-14T22:13:20Z.
        val now = 1_700_000_000_000L
        assertTrue(TunnelConfigBuilder.isSessionExpired("2023-11-14T22:13:19Z", now))
        assertTrue(TunnelConfigBuilder.isSessionExpired("2023-11-14T22:13:20Z", now))
        assertFalse(TunnelConfigBuilder.isSessionExpired("2033-11-14T22:13:20Z", now))
        // Unparseable expiry fails closed: never restore an unverifiable lease.
        assertTrue(TunnelConfigBuilder.isSessionExpired("not-a-date", now))
    }
}
