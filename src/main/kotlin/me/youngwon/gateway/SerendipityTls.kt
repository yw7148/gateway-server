package me.youngwon.gateway

import io.netty.handler.ssl.ClientAuth
import io.netty.handler.ssl.SslContext
import io.netty.handler.ssl.SslContextBuilder
import io.netty.handler.ssl.SslProvider
import java.net.Socket
import java.nio.file.Files
import java.nio.file.Path
import java.security.KeyFactory
import java.security.KeyStore
import java.security.cert.CertPathValidator
import java.security.cert.CertificateException
import java.security.cert.CertificateFactory
import java.security.cert.PKIXParameters
import java.security.cert.TrustAnchor
import java.security.cert.X509Certificate
import java.security.spec.PKCS8EncodedKeySpec
import java.util.Base64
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
    private val authority = certificates(directory.resolve("ca.crt")).single()
    private val chain = certificates(directory.resolve("tls.crt"))
    private val privateKey = readKey(directory.resolve("tls.key"))

    init {
        authority.checkValidity()
        require(authority.basicConstraints >= 0)
        val certificatePath = factory.generateCertPath(chain.dropLastWhile { it == authority })
        require(certificatePath.certificates.isNotEmpty())
        val parameters = PKIXParameters(setOf(TrustAnchor(authority, null))).apply { isRevocationEnabled = false }
        CertPathValidator.getInstance("PKIX").validate(certificatePath, parameters)
    }

    fun requireIndependent(other: SerendipityTls) {
        require(!authority.publicKey.encoded.contentEquals(other.authority.publicKey.encoded)) {
            "Serendipity TLS hops must use independent authorities."
        }
        require(!chain.first().publicKey.encoded.contentEquals(other.chain.first().publicKey.encoded)) {
            "Serendipity TLS roles must use separate keys."
        }
    }

    fun server(ownName: String, peerName: String): SslContext {
        checkLeaf(chain.first(), ownName, SERVER_AUTH)
        return SslContextBuilder.forServer(privateKey, *chain.toTypedArray())
            .sslProvider(SslProvider.JDK).protocols("TLSv1.3", "TLSv1.2")
            .trustManager(trust(peerName, CLIENT_AUTH)).clientAuth(ClientAuth.REQUIRE).build()
    }

    fun client(ownName: String, peerName: String): SslContext {
        checkLeaf(chain.first(), ownName, CLIENT_AUTH)
        return SslContextBuilder.forClient().keyManager(privateKey, *chain.toTypedArray())
            .sslProvider(SslProvider.JDK).protocols("TLSv1.3", "TLSv1.2")
            .trustManager(trust(peerName, SERVER_AUTH)).build()
    }

    private fun certificates(path: Path): List<X509Certificate> =
        Files.newInputStream(path).use { input ->
            factory.generateCertificates(input).map { it as X509Certificate }
        }

    private fun trust(peerName: String, usage: String): X509ExtendedTrustManager {
        val anchors = KeyStore.getInstance(KeyStore.getDefaultType()).apply {
            load(null, null)
            setCertificateEntry("serendipity", authority)
        }
        val trust = TrustManagerFactory.getInstance("PKIX").apply { init(anchors) }
            .trustManagers.filterIsInstance<X509ExtendedTrustManager>().single()
        return NamedPeerTrust(trust, peerName, usage)
    }

    private fun readKey(path: Path): java.security.PrivateKey {
        val pem = Files.readString(path).trim()
        val match = Regex("-----BEGIN PRIVATE KEY-----\\s+([A-Za-z0-9+/=\\s]+)-----END PRIVATE KEY-----")
            .matchEntire(pem) ?: throw IllegalArgumentException("Serendipity TLS requires a PKCS#8 PEM private key.")
        val decoded = Base64.getMimeDecoder().decode(match.groupValues[1])
        try {
            val spec = PKCS8EncodedKeySpec(decoded)
            return listOf("RSA", "EC", "Ed25519", "Ed448").firstNotNullOfOrNull {
                runCatching { KeyFactory.getInstance(it).generatePrivate(spec) }.getOrNull()
            } ?: throw IllegalArgumentException("Unsupported Serendipity TLS private key.")
        } finally {
            decoded.fill(0)
        }
    }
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
    private val name: String,
    private val usage: String,
) : X509ExtendedTrustManager() {
    private fun check(chain: Array<X509Certificate>, expected: String, validate: () -> Unit) {
        if (usage != expected || chain.isEmpty()) throw CertificateException("Unexpected Serendipity TLS peer role.")
        validate()
        checkLeaf(chain[0], name, usage)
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
