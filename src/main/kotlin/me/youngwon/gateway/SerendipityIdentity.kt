package me.youngwon.gateway

import io.netty.util.NetUtil
import java.net.InetAddress
import java.security.MessageDigest
import java.security.SecureRandom
import java.time.Clock
import java.time.Duration
import java.util.HexFormat
import javax.crypto.Mac
import javax.crypto.spec.SecretKeySpec
import org.springframework.http.ResponseCookie

internal class SerendipityIdentity(
    keyHex: String,
    private val local: Boolean,
    trustedProxyIps: String,
    private val clock: Clock = Clock.systemUTC(),
) {
    private val key: SecretKeySpec
    private val proxyAddresses: Set<InetAddress>
    private val cookieName = if (local) "devhub-serendipity-local" else "__Secure-devhub-serendipity"

    init {
        require(keyHex.matches(Regex("[0-9a-fA-F]{64}"))) {
            "DEVHUB_SERENDIPITY_CLIENT_KEY must be a 32-byte key in hex."
        }
        key = SecretKeySpec(HEX.parseHex(keyHex), HMAC)
        require(!local || trustedProxyIps.isBlank()) {
            "DEVHUB_SERENDIPITY_TRUSTED_PROXY_IPS must be unset in the local profile."
        }
        proxyAddresses = trustedProxyIps.takeUnless(String::isBlank)?.split(',')?.map { value ->
            val address = parseAddress(value.trim())
            require(address != null && !address.isAnyLocalAddress && !address.isMulticastAddress) {
                "DEVHUB_SERENDIPITY_TRUSTED_PROXY_IPS requires exact numeric peer addresses."
            }
            address
        }?.toSet().orEmpty()
    }

    fun browserId(cookieHeaders: List<String>): String? {
        val cookie = cookieHeaders.asSequence().flatMap { it.splitToSequence(';') }
            .map(String::trim).filter { it.substringBefore('=').trim() == cookieName }
            .map { it.substringAfter('=', "") }.singleOrNull() ?: return null
        val (expires, id, signature) = COOKIE_FORMAT.matchEntire(cookie)?.destructured ?: return null
        val now = clock.instant().epochSecond
        if (expires.toLong() !in (now + 1)..(now + COOKIE_TTL.seconds)) return null

        val expected = mac("cookie-signature", "v1.$expires.$id".toByteArray(Charsets.US_ASCII))
        if (!MessageDigest.isEqual(expected, HEX.parseHex(signature))) return null
        return HEX.formatHex(mac("browser-id", HEX.parseHex(id)))
    }

    fun issueCookie(): ResponseCookie {
        val expires = clock.instant().plus(COOKIE_TTL).epochSecond
        val id = HEX.formatHex(ByteArray(32).also(RANDOM::nextBytes))
        val payload = "v1.$expires.$id"
        val signature = HEX.formatHex(mac("cookie-signature", payload.toByteArray(Charsets.US_ASCII)))
        return ResponseCookie.from(cookieName, "$payload.$signature")
            .path("/api/devhub/lab/serendipity/")
            .maxAge(COOKIE_TTL).httpOnly(true).secure(!local).sameSite("Strict").build()
    }

    fun ipId(peer: InetAddress?, connectingIp: List<String>, cloudflareWorker: Boolean): String? {
        val address = if (local) {
            peer?.takeIf { it.isLoopbackAddress }
        } else {
            // Only the dedicated edge peer may supply one edge-overwritten visitor address.
            if (peer !in proxyAddresses || cloudflareWorker) return null
            connectingIp.singleOrNull()?.let(::parseAddress)?.takeIf(::isVisitorAddress)
        } ?: return null
        return HEX.formatHex(mac("ip-id", address.address))
    }

    private fun mac(domain: String, bytes: ByteArray): ByteArray = Mac.getInstance(HMAC).run {
        init(key)
        update("serendipity-v1:$domain\u0000".toByteArray(Charsets.US_ASCII))
        doFinal(bytes)
    }

    private fun isVisitorAddress(address: InetAddress): Boolean {
        val bytes = address.address
        return !address.isAnyLocalAddress && !address.isLoopbackAddress && !address.isLinkLocalAddress &&
            !address.isMulticastAddress && address != WORKER_ADDRESS &&
            (bytes.size != 4 || (bytes[0].toInt() and 0xff) < 240)
    }

    private companion object {
        const val HMAC = "HmacSHA256"
        val HEX: HexFormat = HexFormat.of()
        val RANDOM = SecureRandom()
        val COOKIE_TTL: Duration = Duration.ofDays(30)
        val COOKIE_FORMAT = Regex("v1\\.([1-9][0-9]{0,11})\\.([0-9a-f]{64})\\.([0-9a-f]{64})")
        val NUMERIC_IP = Regex("[0-9a-fA-F:.]{2,45}")
        val WORKER_ADDRESS = parseAddress("2a06:98c0:3600::103")

        fun parseAddress(value: String): InetAddress? {
            if (!NUMERIC_IP.matches(value)) return null
            return NetUtil.createByteArrayFromIpAddressString(value)?.let(InetAddress::getByAddress)
        }
    }
}
