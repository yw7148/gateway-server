package me.youngwon.gateway

import java.net.InetAddress
import java.time.Clock
import java.time.Duration
import java.time.Instant
import java.time.ZoneOffset
import org.assertj.core.api.Assertions.assertThat
import org.assertj.core.api.Assertions.assertThatIllegalArgumentException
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
    fun `only a configured native peer and one eligible edge address can establish visitor identity`() {
        val trusted = InetAddress.getByAddress(byteArrayOf(10, 0, 0, 4))
        val direct = InetAddress.getByAddress(byteArrayOf(10, 0, 0, 5))
        val allowed = identity(proxy = "10.0.0.4,10.0.0.6")
        val v4 = "203.0.113.4"
        val v6 = "2001:db8:0:0:0:0:0:1"
        assertThat(allowed.ipId(trusted, listOf(v4), false)).matches("[0-9a-f]{64}")
        assertThat(allowed.ipId(trusted, listOf(v6), false)).matches("[0-9a-f]{64}")
            .isEqualTo(allowed.ipId(trusted, listOf("2001:db8::1"), false))
        assertThat(allowed.ipId(direct, listOf(v4), false)).isNull()
        assertThat(identity().ipId(trusted, listOf(v4), false)).isNull()
        assertThat(allowed.ipId(trusted, listOf(v4), true)).isNull()
        for (headers in listOf(emptyList(), listOf(v4, v4), listOf("$v4, $v4"), listOf("$v4:443"),
            listOf("2606:4700::1%eth0"), listOf("[2001:db8::1]"), listOf("2a06:98c0:3600::103"),
            listOf("240.12.34.56"), listOf("127.0.0.1"), listOf("fe80::1"), listOf("resolver.invalid"))) {
            assertThat(allowed.ipId(trusted, headers, false)).isNull()
        }
        assertThatIllegalArgumentException().isThrownBy { identity(proxy = "10.0.0.0/8") }
        assertThatIllegalArgumentException().isThrownBy { identity(proxy = "connector.invalid") }
    }

    @Test
    fun `local identity only uses the loopback peer regardless of forwarded values`() {
        val local = SerendipityIdentity(key, true, "")
        val loopback = InetAddress.getLoopbackAddress()
        val id = local.ipId(loopback, emptyList(), false)
        assertThat(id).matches("[0-9a-f]{64}")
        assertThat(local.ipId(loopback, listOf("203.0.113.9"), true)).isEqualTo(id)
        assertThat(local.ipId(InetAddress.getByAddress(byteArrayOf(10, 0, 0, 4)), listOf("203.0.113.9"), false))
            .isNull()
        assertThatIllegalArgumentException().isThrownBy { SerendipityIdentity(key, true, "127.0.0.1") }
    }

    private fun identity(now: Instant = issuedAt, signingKey: String = key, proxy: String = "") =
        SerendipityIdentity(signingKey, false, proxy, Clock.fixed(now, ZoneOffset.UTC))
}
