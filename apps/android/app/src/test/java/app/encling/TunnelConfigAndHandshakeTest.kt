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
}
