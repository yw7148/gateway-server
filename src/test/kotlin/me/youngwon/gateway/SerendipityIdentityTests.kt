package me.youngwon.gateway

import java.net.InetAddress
import java.time.Clock
import java.time.Duration
import java.time.Instant
import java.time.ZoneOffset
import org.assertj.core.api.Assertions.assertThat
import org.junit.jupiter.api.Test

class SerendipityIdentityTests {
    private val issuedAt = Instant.parse("2026-12-16T12:00:00Z")
    private val key = "4d".repeat(32)

    @Test
    fun `cookie validity is server enforced at the expiry boundary and across signing keys`() {
        val source = identity()
        val issued = source.issueCookie()
        val header = "${issued.name}=${issued.value}"
        val client = source.browserId(listOf(header))
        assertThat(client).matches("[0-9a-f]{64}")
        assertThat(identity(now = issuedAt.plus(Duration.ofDays(30)).minusSeconds(1)).browserId(listOf(header)))
            .isEqualTo(client)
        assertThat(identity(now = issuedAt.plus(Duration.ofDays(30))).browserId(listOf(header))).isNull()
        assertThat(identity(signingKey = "a0".repeat(32)).browserId(listOf(header))).isNull()
        assertThat(source.browserId(listOf(header, header))).isNull()
        assertThat(source.browserId(listOf("session=fixture; $header"))).isEqualTo(client)

        val replacement = identity(now = issuedAt.plus(Duration.ofDays(30))).issueCookie()
        assertThat(replacement.value).isNotEqualTo(issued.value)
    }

    @Test
    fun `only globally routable visitor addresses are accepted for authenticated input`() {
        val identity = identity()
        val v4 = visitorAddress("8.8.4.4")
        val v6 = visitorAddress("2606:4700:0:0:0:0:0:1")
        assertThat(identity.authenticatedIpId(v4)).matches("[0-9a-f]{64}")
        assertThat(identity.authenticatedIpId(v6)).matches("[0-9a-f]{64}")
            .isEqualTo(identity.authenticatedIpId(visitorAddress("2606:4700::1")))
        assertThat(identity.authenticatedIpId(null)).isNull()
        for (address in listOf("8.8.4.4, 8.8.4.4", "8.8.4.4:443", "203.0.113.4", "100.64.0.1",
            "2606:4700::1%eth0", "[2606:4700::1]", "2a06:98c0:3600::103", "240.12.34.56",
            "127.0.0.1", "::ffff:127.0.0.1", "fe80::1", "fc00::1", "2001:db8::1", "resolver.invalid")) {
            assertThat(visitorAddress(address)).isNull()
        }
    }

    @Test
    fun `local identity only uses the loopback peer`() {
        val local = SerendipityIdentity(key, true)
        assertThat(local.localIpId(InetAddress.getLoopbackAddress())).matches("[0-9a-f]{64}")
        assertThat(local.localIpId(InetAddress.getByAddress(byteArrayOf(10, 0, 0, 4)))).isNull()
        assertThat(local.authenticatedIpId(visitorAddress("8.8.4.4"))).isNull()
    }

    private fun identity(now: Instant = issuedAt, signingKey: String = key) =
        SerendipityIdentity(signingKey, false, Clock.fixed(now, ZoneOffset.UTC))
}
