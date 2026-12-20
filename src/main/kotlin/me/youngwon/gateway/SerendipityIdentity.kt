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
    private val clock: Clock = Clock.systemUTC(),
) {
    private val key: SecretKeySpec
    private val cookieName = if (local) "devhub-serendipity-local" else SERENDIPITY_COOKIE

    init {
        require(keyHex.matches(Regex("[0-9a-fA-F]{64}"))) {
            "DEVHUB_SERENDIPITY_CLIENT_KEY must be a 32-byte key in hex."
        }
        key = SecretKeySpec(HEX.parseHex(keyHex), HMAC)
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

    fun localIpId(peer: InetAddress?): String? =
        peer?.takeIf { local && it.isLoopbackAddress }?.let(::ipId)

    fun authenticatedIpId(visitor: InetAddress?): String? =
        visitor?.takeUnless { local }?.let(::ipId)

    private fun ipId(address: InetAddress): String = HEX.formatHex(mac("ip-id", address.address))

    private fun mac(domain: String, bytes: ByteArray): ByteArray = Mac.getInstance(HMAC).run {
        init(key)
        update("serendipity-v1:$domain\u0000".toByteArray(Charsets.US_ASCII))
        doFinal(bytes)
    }

    private companion object {
        const val HMAC = "HmacSHA256"
        val HEX: HexFormat = HexFormat.of()
        val RANDOM = SecureRandom()
        val COOKIE_TTL: Duration = Duration.ofDays(30)
        val COOKIE_FORMAT = Regex("v1\\.([1-9][0-9]{0,11})\\.([0-9a-f]{64})\\.([0-9a-f]{64})")
    }
}

internal const val SERENDIPITY_COOKIE = "__Secure-devhub-serendipity"

private val NUMERIC_IP = Regex("[0-9a-fA-F:.]{2,45}")
private val WORKER_ADDRESS = InetAddress.getByAddress(
    NetUtil.createByteArrayFromIpAddressString("2a06:98c0:3600::103"),
)

internal fun visitorAddress(value: String): InetAddress? {
    if (!NUMERIC_IP.matches(value)) return null
    val bytes = NetUtil.createByteArrayFromIpAddressString(value) ?: return null
    val address = InetAddress.getByAddress(bytes)
    if (address.address.size != bytes.size) return null
    val parts = address.address.map { it.toInt() and 0xff }
    val (a, b, c) = parts
    val public = if (parts.size == 4) {
        when (a) {
            0, 10, 127, in 224..255 -> false
            100 -> b !in 64..127
            169 -> b != 254
            172 -> b !in 16..31
            192 -> b != 168 && !(b == 0 && c in setOf(0, 2)) &&
                !(b == 88 && c == 99) && !(b == 31 && c == 196) &&
                !(b == 52 && c == 193) && !(b == 175 && c == 48)
            198 -> b !in 18..19 && !(b == 51 && c == 100)
            203 -> !(b == 0 && c == 113)
            else -> true
        }
    } else {
        a in 0x20..0x3f && !(a == 0x20 && b == 1 && (c <= 1 || (c == 0x0d && parts[3] == 0xb8))) &&
            !(a == 0x20 && b == 2) && !(a == 0x3f && b == 0xff && c < 0x10) &&
            !(a == 0x26 && b == 0x20 && c == 0 && parts[3] == 0x4f && parts[4] == 0x80 && parts[5] == 0)
    }
    return address.takeIf { public && it != WORKER_ADDRESS }
}
