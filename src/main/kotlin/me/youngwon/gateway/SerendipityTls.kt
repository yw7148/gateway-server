package me.youngwon.gateway

import io.netty.buffer.ByteBufAllocator
import io.netty.handler.ssl.ClientAuth
import io.netty.handler.ssl.SslContext
import io.netty.handler.ssl.SslContextBuilder
import io.netty.handler.ssl.SslProvider
import java.net.Socket
import java.nio.file.Files
import java.nio.file.Path
import java.security.GeneralSecurityException
import java.security.KeyFactory
import java.security.KeyStore
import java.security.PrivateKey
import java.security.PublicKey
import java.security.Signature
import java.security.cert.CertPathValidator
import java.security.cert.CertificateException
import java.security.cert.CertificateFactory
import java.security.cert.PKIXParameters
import java.security.cert.TrustAnchor
import java.security.cert.X509Certificate
import java.security.interfaces.DSAPublicKey
import java.security.interfaces.ECPublicKey
import java.security.interfaces.EdECPublicKey
import java.security.interfaces.RSAPublicKey
import java.security.spec.PKCS8EncodedKeySpec
import java.util.Base64
import javax.net.ssl.KeyManagerFactory
import javax.net.ssl.SSLEngine
import javax.net.ssl.TrustManagerFactory
import javax.net.ssl.X509ExtendedTrustManager

internal const val RELAY_DNS = "serendipity-relay.devhub.svc.cluster.local"
internal const val GATEWAY_DNS = "serendipity-gateway.devhub.svc.cluster.local"
internal const val GATEWAY_CLIENT_DNS = "serendipity-gateway-client.devhub.svc.cluster.local"
internal const val WEB_DNS = "serendipity-web.devhub.svc.cluster.local"
internal val SERENDIPITY_TLS_ROOT: Path = Path.of("/run/serendipity/tls")

private const val SERVER_AUTH = "1.3.6.1.5.5.7.3.1"
private const val CLIENT_AUTH = "1.3.6.1.5.5.7.3.2"

internal class SerendipityTls(directory: Path) {
    private val factory = CertificateFactory.getInstance("X.509")
    private val authorities = certificates(directory.resolve("ca.crt"), 2)
    private val leaf = certificates(directory.resolve("tls.crt"), 1).single()
    private val privateKey = readKey(directory.resolve("tls.key"))

    init {
        authorities.forEach(::checkRoot)
        require(authorities.size == 1 || !sameKey(authorities[0].publicKey, authorities[1].publicKey)) {
            "The Serendipity trust bundle contains a repeated authority key."
        }
        leaf.checkValidity()
        require(leaf.basicConstraints < 0) { "Serendipity TLS requires an end-entity certificate." }
        val authority = directIssuer(leaf, authorities)
        val certificatePath = factory.generateCertPath(listOf(leaf))
        val parameters = PKIXParameters(setOf(TrustAnchor(authority, null))).apply { isRevocationEnabled = false }
        CertPathValidator.getInstance("PKIX").validate(certificatePath, parameters)
        checkKeyPair(privateKey, leaf.publicKey)
    }

    fun requireIndependent(other: SerendipityTls) {
        require(authorities.none { a -> other.authorities.any { b -> sameKey(a.publicKey, b.publicKey) } }) {
            "Serendipity TLS hops must use independent authorities."
        }
        require(!sameKey(leaf.publicKey, other.leaf.publicKey)) {
            "Serendipity TLS roles must use separate keys."
        }
    }

    fun server(ownName: String, peerName: String): SslContext {
        checkLeaf(leaf, ownName, SERVER_AUTH)
        val keys = KeyStore.getInstance("PKCS12").apply {
            load(null, null)
            setKeyEntry("leaf", privateKey, charArrayOf(), arrayOf(leaf))
        }
        val managers = KeyManagerFactory.getInstance(KeyManagerFactory.getDefaultAlgorithm()).apply {
            init(keys, charArrayOf())
        }
        val verifier = trust(peerName, CLIENT_AUTH)
        return PerConnectionServerContext {
            SslContextBuilder.forServer(managers)
                .sslProvider(SslProvider.JDK).protocols("TLSv1.3", "TLSv1.2")
                .trustManager(verifier).clientAuth(ClientAuth.REQUIRE).build()
        }
    }

    fun client(ownName: String, peerName: String): SslContext {
        checkLeaf(leaf, ownName, CLIENT_AUTH)
        return SslContextBuilder.forClient().keyManager(privateKey, leaf)
            .sslProvider(SslProvider.JDK).protocols("TLSv1.3", "TLSv1.2")
            .trustManager(trust(peerName, SERVER_AUTH)).build()
    }

    private fun certificates(path: Path, limit: Int): List<X509Certificate> =
        pemBlocks(path, "CERTIFICATE", limit).map { der ->
            val cert = factory.generateCertificate(der.inputStream()) as X509Certificate
            require(cert.encoded.contentEquals(der)) { "Invalid Serendipity certificate encoding." }
            cert
        }

    private fun trust(peerName: String, usage: String): X509ExtendedTrustManager {
        val anchors = KeyStore.getInstance(KeyStore.getDefaultType()).apply {
            load(null, null)
            authorities.forEachIndexed { index, authority -> setCertificateEntry("serendipity-$index", authority) }
        }
        val trust = TrustManagerFactory.getInstance("PKIX").apply { init(anchors) }
            .trustManagers.filterIsInstance<X509ExtendedTrustManager>().single()
        return NamedPeerTrust(trust, authorities, peerName, usage)
    }

    private fun readKey(path: Path): PrivateKey {
        val decoded = pemBlocks(path, "PRIVATE KEY", 1).single()
        try {
            requireCompleteDerSequence(decoded)
            val spec = PKCS8EncodedKeySpec(decoded)
            return listOf("RSA", "EC", "Ed25519", "Ed448").firstNotNullOfOrNull {
                runCatching { KeyFactory.getInstance(it).generatePrivate(spec) }.getOrNull()
            } ?: throw IllegalArgumentException("Unsupported Serendipity TLS private key.")
        } finally {
            decoded.fill(0)
        }
    }
}

// A new TCP connection can resume a previous JSSE session without invoking NamedPeerTrust.
// Share the loaded identity and verifier, but never the session cache or ticket keys.
private class PerConnectionServerContext(private val create: () -> SslContext) : SslContext(false) {
    private val settings = create()

    override fun isClient() = false
    override fun cipherSuites() = settings.cipherSuites()
    override fun applicationProtocolNegotiator() = settings.applicationProtocolNegotiator()
    override fun sessionContext() = settings.sessionContext()
    override fun newEngine(alloc: ByteBufAllocator) = create().newEngine(alloc)
    override fun newEngine(alloc: ByteBufAllocator, peerHost: String, peerPort: Int) =
        create().newEngine(alloc, peerHost, peerPort)
}

private fun pemBlocks(path: Path, label: String, limit: Int): List<ByteArray> {
    val pem = Files.readString(path)
    val block = Regex(
        "-----BEGIN $label-----[ \\t]*\\r?\\n([A-Za-z0-9+/= \\t\\r\\n]+)\\r?\\n-----END $label-----[ \\t]*(?:\\r?\\n|\\z)",
    )
    val contents = mutableListOf<String>()
    var offset = 0
    while (offset < pem.length) {
        if (pemWhitespace(pem[offset])) {
            offset++
            continue
        }
        require(contents.size < limit) { "Unexpected number of Serendipity $label PEM blocks." }
        val match = block.matchAt(pem, offset) ?: throw IllegalArgumentException("Invalid Serendipity $label PEM.")
        contents += match.groupValues[1].filterNot(::pemWhitespace)
        offset = match.range.last + 1
    }
    require(contents.isNotEmpty()) { "Missing Serendipity $label PEM." }
    return contents.map { content ->
        Base64.getDecoder().decode(content).also { bytes ->
            require(Base64.getEncoder().encodeToString(bytes) == content) { "Invalid Serendipity $label encoding." }
        }
    }
}

private fun pemWhitespace(char: Char): Boolean = char == ' ' || char == '\t' || char == '\r' || char == '\n'

// KeyFactory may otherwise accept a valid PKCS#8 object followed by extra DER bytes.
private fun requireCompleteDerSequence(der: ByteArray) {
    val error = "Invalid Serendipity PKCS#8 sequence."
    require(der.size >= 2 && der[0] == 0x30.toByte()) { error }
    val length = der[1].toInt() and 0xff
    if (length < 128) {
        require(length == der.size - 2) { error }
        return
    }
    val octets = length and 0x7f
    require(octets in 1..4 && der.size > 2 + octets && der[2] != 0.toByte()) { error }
    val size = (2 until 2 + octets).fold(0L) { n, i -> (n shl 8) or (der[i].toLong() and 0xff) }
    require(size >= 128 && size == (der.size - 2 - octets).toLong()) { error }
}

private fun checkRoot(authority: X509Certificate) {
    authority.checkValidity()
    val usage = authority.keyUsage
    if (authority.basicConstraints < 0 || authority.subjectX500Principal != authority.issuerX500Principal ||
        authority.hasUnsupportedCriticalExtension() || (usage != null && usage.getOrNull(5) != true)
    ) throw CertificateException("Serendipity TLS requires a self-signed CA with certificate signing usage.")
    authority.verify(authority.publicKey)
}

private fun directIssuer(leaf: X509Certificate, authorities: List<X509Certificate>): X509Certificate {
    val authority = authorities.singleOrNull { root ->
        leaf.issuerX500Principal == root.subjectX500Principal && !sameKey(leaf.publicKey, root.publicKey) &&
            hasSignatureFrom(leaf, root.publicKey)
    } ?: throw CertificateException("Serendipity TLS leaf must be issued directly by one trusted authority.")
    authority.checkValidity()
    return authority
}

private fun hasSignatureFrom(cert: X509Certificate, key: PublicKey): Boolean = try {
    cert.verify(key)
    true
} catch (_: GeneralSecurityException) {
    false
}

private fun checkKeyPair(key: PrivateKey, publicKey: PublicKey) {
    val algorithm = when (publicKey) {
        is RSAPublicKey -> "SHA256withRSA"
        is ECPublicKey -> "SHA256withECDSA"
        is EdECPublicKey -> publicKey.params.name
        else -> throw CertificateException("Unsupported Serendipity TLS leaf key.")
    }
    val proof = "Serendipity TLS local key check".toByteArray(Charsets.US_ASCII)
    val signature = Signature.getInstance(algorithm).apply {
        initSign(key)
        update(proof)
    }.sign()
    val valid = Signature.getInstance(algorithm).apply {
        initVerify(publicKey)
        update(proof)
    }.verify(signature)
    if (!valid) throw CertificateException("Serendipity TLS private key does not match its leaf certificate.")
}

private fun sameKey(first: PublicKey, second: PublicKey): Boolean = when {
    first is RSAPublicKey && second is RSAPublicKey ->
        first.modulus == second.modulus && first.publicExponent == second.publicExponent
    first is ECPublicKey && second is ECPublicKey -> first.w == second.w && first.params.curve == second.params.curve &&
        first.params.generator == second.params.generator && first.params.order == second.params.order &&
        first.params.cofactor == second.params.cofactor
    first is EdECPublicKey && second is EdECPublicKey -> first.params.name == second.params.name &&
        first.point.isXOdd == second.point.isXOdd && first.point.y == second.point.y
    first is DSAPublicKey && second is DSAPublicKey && first.params != null && second.params != null ->
        first.y == second.y && first.params.g == second.params.g && first.params.p == second.params.p &&
        first.params.q == second.params.q
    else -> first.encoded.contentEquals(second.encoded)
}

private fun checkLeaf(cert: X509Certificate, name: String, usage: String) {
    cert.checkValidity()
    val san = cert.subjectAlternativeNames?.singleOrNull()
    if (cert.basicConstraints >= 0 || cert.extendedKeyUsage != listOf(usage) ||
        san?.getOrNull(0) != 2 || san.getOrNull(1) != name
    ) throw CertificateException("Unexpected Serendipity TLS certificate identity or usage.")
}

private class NamedPeerTrust(
    private val delegate: X509ExtendedTrustManager,
    private val authorities: List<X509Certificate>,
    private val name: String,
    private val usage: String,
) : X509ExtendedTrustManager() {
    private fun check(chain: Array<X509Certificate>, expected: String, validate: () -> Unit) {
        // Node may send the web leaf's root even when tls.crt contains only the leaf.
        val webChain = name == WEB_DNS && usage == SERVER_AUTH && chain.size == 2
        if (usage != expected || (chain.size != 1 && !webChain)) {
            throw CertificateException("Unexpected Serendipity TLS peer chain or role.")
        }
        checkLeaf(chain[0], name, usage)
        val issuer = directIssuer(chain[0], authorities)
        if (webChain && chain[1] != issuer) {
            throw CertificateException("Unexpected Serendipity web issuer.")
        }
        validate()
    }

    override fun getAcceptedIssuers(): Array<X509Certificate> = delegate.acceptedIssuers
    override fun checkClientTrusted(chain: Array<X509Certificate>, authType: String) =
        check(chain, CLIENT_AUTH) { delegate.checkClientTrusted(chain, authType) }
    override fun checkClientTrusted(chain: Array<X509Certificate>, authType: String, socket: Socket) =
        check(chain, CLIENT_AUTH) { delegate.checkClientTrusted(chain, authType, socket) }
    override fun checkClientTrusted(chain: Array<X509Certificate>, authType: String, engine: SSLEngine) =
        check(chain, CLIENT_AUTH) { delegate.checkClientTrusted(chain, authType, engine) }
    override fun checkServerTrusted(chain: Array<X509Certificate>, authType: String) =
        check(chain, SERVER_AUTH) { delegate.checkServerTrusted(chain, authType) }
    override fun checkServerTrusted(chain: Array<X509Certificate>, authType: String, socket: Socket) =
        check(chain, SERVER_AUTH) { delegate.checkServerTrusted(chain, authType, socket) }
    override fun checkServerTrusted(chain: Array<X509Certificate>, authType: String, engine: SSLEngine) =
        check(chain, SERVER_AUTH) { delegate.checkServerTrusted(chain, authType, engine) }
}
