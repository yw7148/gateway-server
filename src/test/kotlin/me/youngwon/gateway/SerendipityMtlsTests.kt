package me.youngwon.gateway

import io.netty.handler.ssl.ClientAuth
import io.netty.handler.ssl.SslContextBuilder
import io.netty.resolver.AbstractAddressResolver
import io.netty.resolver.AddressResolverGroup
import io.netty.util.concurrent.EventExecutor
import io.netty.util.concurrent.Promise
import java.net.InetAddress
import java.net.InetSocketAddress
import java.net.Socket
import java.net.URI
import java.nio.file.Files
import java.nio.file.Path
import java.security.GeneralSecurityException
import java.time.Duration
import java.util.Base64
import java.util.concurrent.TimeUnit
import java.util.concurrent.atomic.AtomicInteger
import java.util.concurrent.atomic.AtomicReference
import org.assertj.core.api.Assertions.assertThat
import org.assertj.core.api.Assertions.assertThatThrownBy
import org.junit.jupiter.api.BeforeAll
import org.junit.jupiter.api.Test
import org.junit.jupiter.api.TestInstance
import org.junit.jupiter.api.io.TempDir
import org.springframework.http.HttpHeaders
import org.springframework.http.HttpMethod
import org.springframework.http.HttpStatusCode
import org.springframework.http.MediaType
import org.springframework.test.web.reactive.server.WebTestClient
import reactor.netty.http.HttpProtocol
import reactor.netty.http.server.HttpServer

@TestInstance(TestInstance.Lifecycle.PER_CLASS)
class SerendipityMtlsTests {
    private lateinit var sandbox: Path
    private lateinit var relayCa: Authority
    private lateinit var webCa: Authority
    private lateinit var relayRoot: Path
    private lateinit var gatewayRoot: Path
    private lateinit var webLeaf: Path
    private val serial = AtomicInteger()

    @BeforeAll
    fun prepareCertificates(@TempDir folder: Path) {
        sandbox = folder
        relayCa = Authority(sandbox.resolve("relay-ca"))
        webCa = Authority(sandbox.resolve("web-ca"))
        relayRoot = sandbox.resolve("relay")
        gatewayRoot = sandbox.resolve("gateway")
        webLeaf = webCa.leaf(sandbox.resolve("web"), WEB_DNS, "serverAuth")
        relayCa.leaf(relayRoot.resolve("egress"), RELAY_DNS, "clientAuth")
        relayCa.leaf(gatewayRoot.resolve("ingress"), GATEWAY_DNS, "serverAuth")
        webCa.leaf(gatewayRoot.resolve("egress"), GATEWAY_CLIENT_DNS, "clientAuth")
    }

    @Test
    fun `both real TLS hops preserve the browser contract and send only the exact web wire headers`() {
        WebFixture().use { web ->
            gateway(web).use { gateway ->
                relay(gateway).use { relay ->
                    val browser = browser(relay)
                    preflight(browser).expectStatus().isOk
                        .expectHeader().valueEquals(HttpHeaders.ACCESS_CONTROL_ALLOW_ORIGIN, SERENDIPITY_ORIGIN)
                        .expectHeader().valueEquals(HttpHeaders.ACCESS_CONTROL_ALLOW_CREDENTIALS, "true")
                    assertThat(web.calls.get()).isZero()

                    val first = post(browser, visitor = true).exchange().expectStatus().isEqualTo(428)
                        .expectBody().isEmpty
                    val cookie = requireNotNull(first.responseHeaders.getFirst(HttpHeaders.SET_COOKIE)).substringBefore(';')
                    assertWire(web.last.get(), browser = false, ip = true)

                    post(browser, cookie = cookie).exchange().expectStatus().isEqualTo(428)
                    assertWire(web.last.get(), browser = true, ip = false)

                    post(browser).exchange().expectStatus().isEqualTo(428)
                    assertWire(web.last.get(), browser = false, ip = false)

                    post(browser, cookie = cookie, visitor = true).exchange().expectStatus().isOk
                        .expectHeader().valueEquals(HttpHeaders.ACCESS_CONTROL_EXPOSE_HEADERS, HttpHeaders.RETRY_AFTER)
                        .expectBody().json(REPLY)
                    assertWire(web.last.get(), browser = true, ip = true)
                    assertThat(web.calls.get()).isEqualTo(4)
                    assertThat(web.eligible.get()).isEqualTo(1)
                }
            }
        }
    }

    @Test
    fun `relay rejects noncontract requests before opening a Gateway connection`() {
        val connected = AtomicInteger()
        val requests = AtomicInteger()
        val server = HttpServer.create().host("127.0.0.1").port(0).protocol(HttpProtocol.HTTP11)
            .secure { it.sslContext(SerendipityTls(gatewayRoot.resolve("ingress")).server(GATEWAY_DNS, RELAY_DNS)) }
            .doOnConnection { connected.incrementAndGet() }
            .handle { _, response -> requests.incrementAndGet(); response.status(200).send() }.bindNow()
        try {
            val target = URI.create("https://$GATEWAY_DNS:${server.port()}")
            LoopbackResolver(target).use { resolver ->
                startSerendipityRelay(relayRoot, 0, target, resolver).use { relay ->
                    assertDenials(relay.port)
                    assertThat(connected.get()).isZero()
                    assertThat(requests.get()).isZero()
                    preflight(browser(relay)).expectStatus().isOk
                    assertThat(connected.get()).isEqualTo(1)
                    assertThat(requests.get()).isEqualTo(1)
                }
            }
        } finally {
            server.disposeNow()
        }
    }

    @Test
    fun `Gateway independently rejects the raw target wrong method and ambiguous headers`() {
        WebFixture().use { web ->
            gateway(web).use { gateway ->
                val target = URI.create("https://$GATEWAY_DNS:${gateway.port}")
                val context = SerendipityTls(relayRoot.resolve("egress")).client(RELAY_DNS, GATEWAY_DNS)
                val client = relaySockets()
                for ((method, path, additional, code) in denials()) {
                    val socket = client.createSocket("127.0.0.1", gateway.port)
                    assertThat(raw(socket, method, path, additional)).isEqualTo(code)
                }
                LoopbackResolver(target).use { resolver ->
                    val client = serendipityClient(context, resolver = resolver)
                    assertThat(requestStatus(client, target, HttpMethod.GET)).isEqualTo(405)
                }
                assertThat(web.calls.get()).isZero()
            }
        }
    }

    private fun relaySockets(checks: AtomicInteger = AtomicInteger(), presentIdentity: () -> Boolean = { true }):
        javax.net.ssl.SSLSocketFactory {
        val ssl = javax.net.ssl.SSLContext.getInstance("TLS").apply {
            val dir = relayRoot.resolve("egress")
            val certFactory = java.security.cert.CertificateFactory.getInstance("X.509")
            fun cert(name: String) = Files.newInputStream(dir.resolve(name)).use(certFactory::generateCertificate)
            val keyPem = Files.readString(dir.resolve("tls.key")).removePrefix("-----BEGIN PRIVATE KEY-----")
                .substringBefore("-----END PRIVATE KEY-----")
            val key = java.security.KeyFactory.getInstance("RSA").generatePrivate(
                java.security.spec.PKCS8EncodedKeySpec(java.util.Base64.getMimeDecoder().decode(keyPem)))
            val keys = java.security.KeyStore.getInstance("PKCS12").apply {
                load(null)
                setKeyEntry("leaf", key, charArrayOf(), arrayOf(cert("tls.crt")))
            }
            val anchors = java.security.KeyStore.getInstance("PKCS12").apply {
                load(null)
                setCertificateEntry("ca", cert("ca.crt"))
            }
            val managers = javax.net.ssl.KeyManagerFactory.getInstance("SunX509").apply { init(keys, charArrayOf()) }
            val trust = javax.net.ssl.TrustManagerFactory.getInstance("PKIX").apply { init(anchors) }
            val verifier = trust.trustManagers.single() as javax.net.ssl.X509TrustManager
            val counting = object : javax.net.ssl.X509TrustManager by verifier {
                override fun checkServerTrusted(chain: Array<java.security.cert.X509Certificate>, authType: String) {
                    verifier.checkServerTrusted(chain, authType)
                    checks.incrementAndGet()
                }
            }
            val relay = managers.keyManagers.single() as javax.net.ssl.X509KeyManager
            val identity = object : javax.net.ssl.X509KeyManager by relay {
                override fun chooseClientAlias(types: Array<out String>, issuers: Array<out java.security.Principal>?,
                                               socket: Socket?): String? =
                    if (presentIdentity()) relay.chooseClientAlias(types, issuers, socket) else null
            }
            init(arrayOf(identity), arrayOf(counting), null)
        }
        return ssl.socketFactory
    }

    @Test
    fun `first hop checks both TLS versions on every new connection and closes prior channels`() {
        for (version in listOf("TLSv1.3", "TLSv1.2")) {
            val checks = AtomicInteger()
            var presentIdentity = true
            val client = relaySockets(checks) { presentIdentity }
            val calls = AtomicInteger()
            val listener = bindSerendipity("127.0.0.1", 0,
                SerendipityTls(gatewayRoot.resolve("ingress")).server(GATEWAY_DNS, RELAY_DNS)) { exchange ->
                calls.incrementAndGet()
                exchange.response.setComplete()
            }
            fun open(port: Int) = (client.createSocket("127.0.0.1", port) as javax.net.ssl.SSLSocket).apply {
                enabledProtocols = arrayOf(version)
                soTimeout = 3_000
            }
            val held = open(listener.port)
            try {
                listener.use { server ->
                    // The same client cache and server endpoint are reused, including session tickets.
                    repeat(2) {
                        assertThat(raw(open(server.port), "OPTIONS", SERENDIPITY_PATH, "")).isEqualTo(200)
                    }
                    val request = "OPTIONS $SERENDIPITY_PATH HTTP/1.1\r\nHost: $SERENDIPITY_PUBLIC_HOST\r\n\r\n"
                    held.outputStream.write(request.toByteArray())
                    held.outputStream.flush()
                    val reader = held.inputStream.bufferedReader()
                    assertThat(reader.readLine()).startsWith("HTTP/1.1 200")
                    while (requireNotNull(reader.readLine()).isNotEmpty()) { }
                    assertThat(held.session.protocol).isEqualTo(version)
                    assertThat(calls.get()).isEqualTo(3)
                    assertThat(checks.get()).describedAs(version).isEqualTo(3)
                    // Keep the client session cache but stop presenting the relay certificate.
                    presentIdentity = false
                    assertThatThrownBy { raw(open(server.port), "OPTIONS", SERENDIPITY_PATH, "") }
                        .isInstanceOf(java.io.IOException::class.java)
                        .isNotInstanceOf(java.net.SocketTimeoutException::class.java)
                    assertThat(calls.get()).isEqualTo(3)
                }
                assertThat(held.inputStream.read()).isEqualTo(-1)
            } finally {
                held.close()
            }
        }
    }

    @Test
    fun `first hop rejects absent wrong or expired client and wrong server identities`() {
        WebFixture().use { web ->
            gateway(web).use { gateway ->
                val target = URI.create("https://$GATEWAY_DNS:${gateway.port}")
                val wrongLeaf = relayCa.leaf(sandbox.resolve("wrong-relay"), "other.devhub.svc.cluster.local", "clientAuth")
                val untrusted = webCa.leaf(sandbox.resolve("foreign-relay"), RELAY_DNS, "clientAuth")
                val expired = relayCa.leaf(sandbox.resolve("expired-relay"), RELAY_DNS, "clientAuth", expired = true)
                assertThatThrownBy { SerendipityTls(expired) }.isInstanceOf(java.security.GeneralSecurityException::class.java)
                LoopbackResolver(target).use { resolver ->
                    val missing = SslContextBuilder.forClient().trustManager(relayCa.cert.toFile()).build()
                    val wrong = SerendipityTls(wrongLeaf).client("other.devhub.svc.cluster.local", GATEWAY_DNS)
                    val stale = SslContextBuilder.forClient().trustManager(relayCa.cert.toFile())
                        .keyManager(expired.resolve("tls.crt").toFile(), expired.resolve("tls.key").toFile()).build()
                    val foreign = SslContextBuilder.forClient().trustManager(relayCa.cert.toFile())
                        .keyManager(untrusted.resolve("tls.crt").toFile(), untrusted.resolve("tls.key").toFile()).build()
                    val local = relayRoot.resolve("egress")
                    val extraChain = Files.writeString(sandbox.resolve("relay-with-extra-chain.crt"),
                        Files.readString(local.resolve("tls.crt")) + Files.readString(relayCa.cert))
                    val surplus = SslContextBuilder.forClient().trustManager(relayCa.cert.toFile())
                        .keyManager(extraChain.toFile(), local.resolve("tls.key").toFile()).build()
                    for (tls in listOf(missing, wrong, stale, foreign, surplus)) {
                        assertThatThrownBy { requestStatus(serendipityClient(tls, resolver = resolver), target) }
                            .isInstanceOf(org.springframework.web.reactive.function.client.WebClientRequestException::class.java)
                    }
                }
                assertThat(web.calls.get()).isZero()
            }
        }
        val name = "different.devhub.svc.cluster.local"
        val wrongServer = relayCa.leaf(sandbox.resolve("wrong-gateway"), name, "serverAuth")
        val calls = AtomicInteger()
        bindSerendipity("127.0.0.1", 0, SerendipityTls(wrongServer).server(name, RELAY_DNS)) { exchange ->
            calls.incrementAndGet()
            exchange.response.setComplete()
        }.use { server ->
            relay(server).use { relay ->
                preflight(browser(relay)).expectStatus().isEqualTo(503)
                assertThat(calls.get()).isZero()
            }
        }
    }

    @Test
    fun `second hop rejects an unexpected client or a mismatched trusted server identity`() {
        WebFixture(expectedClient = RELAY_DNS).use { web ->
            gateway(web).use { gateway ->
                relay(gateway).use { relay ->
                    post(browser(relay), visitor = true).exchange().expectStatus().isEqualTo(503)
                    assertThat(web.calls.get()).isZero()
                }
            }
        }
        val name = "different-web.devhub.svc.cluster.local"
        val wrongServer = webCa.leaf(sandbox.resolve("wrong-web"), name, "serverAuth")
        WebFixture(leaf = wrongServer, serverName = name).use { web ->
            gateway(web).use { gateway ->
                relay(gateway).use { relay ->
                    post(browser(relay), visitor = true).exchange().expectStatus().isEqualTo(503)
                    assertThat(web.calls.get()).isZero()
                }
            }
        }
    }

    @Test
    fun `only the exact direct root may accompany the Node web server leaf`() {
        // Matching subjects let the fixture's KeyStore send the chains. Only the DER of the
        // actual signer is valid, even if a different root is trusted during rotation.
        val reissued = webCa.reissue(sandbox.resolve("reissued-web-root.crt"), "web-ca")
        val next = Authority(sandbox.resolve("other-rotation-root"), commonName = "web-ca")
        val client = mount(sandbox.resolve("web-overlap-client"), gatewayRoot.resolve("egress"),
            listOf(webCa.cert, next.cert))
        val tls = SerendipityTls(client).client(GATEWAY_CLIENT_DNS, WEB_DNS)
        val cases = listOf(
            listOf(webCa.cert) to true,
            listOf(next.cert) to false,
            listOf(reissued) to false,
            listOf(webCa.cert, next.cert) to false,
        )
        for ((index, case) in cases.withIndex()) {
            val (roots, accepted) = case
            val chain = Files.writeString(sandbox.resolve("node-chain-$index.crt"),
                (listOf(webLeaf.resolve("tls.crt")) + roots).joinToString("\n") { Files.readString(it) })
            val serverTls = SslContextBuilder.forServer(chain.toFile(), webLeaf.resolve("tls.key").toFile())
                .trustManager(webCa.cert.toFile()).clientAuth(ClientAuth.REQUIRE).build()
            val calls = AtomicInteger()
            bindSerendipity("127.0.0.1", 0, serverTls) { exchange ->
                calls.incrementAndGet()
                exchange.response.setComplete()
            }.use { server ->
                val target = URI.create("https://$WEB_DNS:${server.port}")
                LoopbackResolver(target).use { resolver ->
                    val http = serendipityClient(tls, resolver = resolver)
                    if (accepted) {
                        assertThat(requestStatus(http, target)).isEqualTo(200)
                    } else {
                        assertThatThrownBy { requestStatus(http, target) }
                            .isInstanceOf(org.springframework.web.reactive.function.client.WebClientRequestException::class.java)
                    }
                    assertThat(calls.get()).isEqualTo(if (accepted) 1 else 0)
                }
            }
        }
    }

    @Test
    fun `certificate replacement retains signed cookie identity and transport failures never resend`() {
        WebFixture().use { web ->
            gateway(web).use { gateway ->
                val old = relay(gateway)
                val oldPort = old.port
                val cookie = old.use { relay ->
                    val first = post(browser(relay), visitor = true).exchange().expectStatus().isEqualTo(428)
                        .expectBody().isEmpty
                    requireNotNull(first.responseHeaders.getFirst(HttpHeaders.SET_COOKIE)).substringBefore(';')
                }
                assertThatThrownBy { Socket("127.0.0.1", oldPort).close() }
                    .isInstanceOf(java.net.ConnectException::class.java)
                val rotated = sandbox.resolve("rotated-relay")
                relayCa.leaf(rotated.resolve("egress"), RELAY_DNS, "clientAuth")
                relay(gateway, rotated).use { relay ->
                    web.drop = true
                    post(browser(relay), cookie, true).exchange().expectStatus().isEqualTo(503)
                    assertWire(web.last.get(), browser = true, ip = true)
                    assertThat(web.calls.get()).isEqualTo(2)
                }
            }
        }
    }

    @Test
    fun `both HTTP hops roll from old through mixed generations to new only`() {
        val old = Generation(relayRoot, gatewayRoot, webLeaf)
        generationRequest(old, 428)

        val nextRelay = Authority(sandbox.resolve("next-relay-ca"))
        val nextWeb = Authority(sandbox.resolve("next-web-ca"))
        val fresh = Generation(sandbox.resolve("next-relay"), sandbox.resolve("next-gateway"), sandbox.resolve("next-web"))
        nextRelay.leaf(fresh.relay.resolve("egress"), RELAY_DNS, "clientAuth")
        nextRelay.leaf(fresh.gateway.resolve("ingress"), GATEWAY_DNS, "serverAuth")
        nextWeb.leaf(fresh.gateway.resolve("egress"), GATEWAY_CLIENT_DNS, "clientAuth")
        nextWeb.leaf(fresh.web, WEB_DNS, "serverAuth")

        val firstHop = listOf(relayCa.cert, nextRelay.cert)
        val secondHop = listOf(webCa.cert, nextWeb.cert)
        val oldOverlap = overlap(old, firstHop, secondHop, "old-with-overlap")
        val newOverlap = overlap(fresh, firstHop.reversed(), secondHop.reversed(), "new-with-overlap")
        generationRequest(Generation(oldOverlap.relay, newOverlap.gateway, oldOverlap.web), 428)
        generationRequest(Generation(newOverlap.relay, oldOverlap.gateway, newOverlap.web), 428)
        generationRequest(fresh, 428)

        generationRequest(fresh.copy(relay = oldOverlap.relay), 503)
        generationRequest(oldOverlap.copy(relay = fresh.relay), 503)
        generationRequest(fresh.copy(web = oldOverlap.web), 503)

        val oldWebClient = sandbox.resolve("old-egress-new-ingress")
        mount(oldWebClient.resolve("ingress"), fresh.gateway.resolve("ingress"), listOf(nextRelay.cert))
        mount(oldWebClient.resolve("egress"), old.gateway.resolve("egress"), secondHop)
        generationRequest(fresh.copy(gateway = oldWebClient), 503)
    }

    @Test
    fun `a certificate issued for the other hop is rejected even with the correct web DNS name`() {
        val crossed = relayCa.leaf(sandbox.resolve("crossed-web"), WEB_DNS, "serverAuth")
        val webCanAuthenticateGateway = mount(sandbox.resolve("crossed-web-mount"), crossed, listOf(relayCa.cert, webCa.cert))
        generationRequest(Generation(relayRoot, gatewayRoot, webCanAuthenticateGateway), 503)
    }

    @Test
    fun `overlap with the other trust set is rejected even when CA certificates are reissued`() {
        val overlap = Authority(sandbox.resolve("shared-authority"))
        val reissued = overlap.reissue(sandbox.resolve("shared-reissued.crt"))
        val ingress = mount(sandbox.resolve("overlap-ingress"), gatewayRoot.resolve("ingress"),
            listOf(relayCa.cert, overlap.cert))
        val egress = mount(sandbox.resolve("overlap-egress"), gatewayRoot.resolve("egress"),
            listOf(reissued, webCa.cert))
        assertThatThrownBy { SerendipityTls(ingress).requireIndependent(SerendipityTls(egress)) }
            .isInstanceOf(IllegalArgumentException::class.java)
    }

    @Test
    fun `startup rejects malformed mounts duplicate or excess roots and a mismatched key`() {
        val leaf = relayRoot.resolve("egress")
        val reissued = relayCa.reissue(sandbox.resolve("relay-reissued.crt"))
        val third = Authority(sandbox.resolve("third-trust-root"))
        for ((index, roots) in listOf(emptyList(), listOf(relayCa.cert, relayCa.cert),
            listOf(relayCa.cert, reissued), listOf(relayCa.cert, webCa.cert, third.cert)).withIndex()) {
            val invalid = mount(sandbox.resolve("invalid-trust-$index"), leaf, roots)
            assertThatThrownBy { SerendipityTls(invalid) }.isInstanceOf(IllegalArgumentException::class.java)
        }

        val nonSelfSigned = Authority(sandbox.resolve("issued-ca"), issuer = relayCa)
        for ((index, invalidRoot) in listOf(nonSelfSigned.cert, leaf.resolve("tls.crt")).withIndex()) {
            val invalid = mount(sandbox.resolve("invalid-ca-$index"), leaf, listOf(relayCa.cert, invalidRoot))
            assertThatThrownBy { SerendipityTls(invalid) }.isInstanceOf(GeneralSecurityException::class.java)
        }
        val notDirect = nonSelfSigned.leaf(sandbox.resolve("intermediate-issued"), RELAY_DNS, "clientAuth")
        val invalidChain = mount(sandbox.resolve("intermediate-mount"), notDirect, listOf(relayCa.cert))
        assertThatThrownBy { SerendipityTls(invalidChain) }.isInstanceOf(GeneralSecurityException::class.java)

        val badKey = mount(sandbox.resolve("bad-key"), leaf, listOf(relayCa.cert), webLeaf.resolve("tls.key"))
        assertThatThrownBy { SerendipityTls(badKey) }.isInstanceOf(GeneralSecurityException::class.java)

        val pem = Files.readString(relayCa.cert)
        val leafPem = Files.readString(leaf.resolve("tls.crt"))
        val keyPem = Files.readString(leaf.resolve("tls.key"))
        val keyDer = Base64.getMimeDecoder().decode(keyPem.substringAfter("-----BEGIN PRIVATE KEY-----")
            .substringBefore("-----END PRIVATE KEY-----"))
        val extraDer = Base64.getEncoder().encodeToString(keyDer + 0.toByte())
        for ((index, change) in listOf(
            "ca.crt" to "extra text\n$pem",
            "ca.crt" to "$pem\nextra text\n${Files.readString(webCa.cert)}",
            "ca.crt" to (pem.trimEnd() + Files.readString(webCa.cert)),
            "tls.crt" to "$leafPem\n$pem",
            "tls.crt" to leafPem.replace("END CERTIFICATE", "END X509 CERTIFICATE"),
            "tls.key" to "$keyPem\nextra text",
            "tls.key" to "$keyPem\n$keyPem",
            "tls.key" to "-----BEGIN PRIVATE KEY-----\n$extraDer\n-----END PRIVATE KEY-----\n",
        ).withIndex()) {
            val invalid = mount(sandbox.resolve("invalid-pem-$index"), leaf, listOf(relayCa.cert))
            Files.writeString(invalid.resolve(change.first), change.second)
            assertThatThrownBy { SerendipityTls(invalid) }.isInstanceOf(IllegalArgumentException::class.java)
        }
    }

    private data class Generation(val relay: Path, val gateway: Path, val web: Path)

    private fun generationRequest(generation: Generation, status: Int) {
        WebFixture(leaf = generation.web).use { web ->
            gateway(web, generation.gateway).use { gateway ->
                relay(gateway, generation.relay).use { relay ->
                    post(browser(relay), visitor = true).exchange().expectStatus().isEqualTo(status)
                    assertThat(web.eligible.get()).isZero()
                    if (status == 428) {
                        assertThat(web.calls.get()).isEqualTo(1)
                        assertWire(web.last.get(), browser = false, ip = true)
                    } else assertThat(web.calls.get()).isZero()
                }
            }
        }
    }

    private fun overlap(generation: Generation, firstHop: List<Path>, secondHop: List<Path>, label: String): Generation {
        val root = sandbox.resolve(label)
        val relay = root.resolve("relay")
        val gateway = root.resolve("gateway")
        mount(relay.resolve("egress"), generation.relay.resolve("egress"), firstHop)
        mount(gateway.resolve("ingress"), generation.gateway.resolve("ingress"), firstHop)
        mount(gateway.resolve("egress"), generation.gateway.resolve("egress"), secondHop)
        return Generation(relay, gateway, mount(root.resolve("web"), generation.web, secondHop))
    }

    private fun mount(directory: Path, leaf: Path, roots: List<Path>, key: Path = leaf.resolve("tls.key")): Path {
        Files.createDirectories(directory)
        Files.copy(leaf.resolve("tls.crt"), directory.resolve("tls.crt"))
        Files.copy(key, directory.resolve("tls.key"))
        Files.writeString(directory.resolve("ca.crt"), roots.joinToString("\n") { Files.readString(it) })
        return directory
    }

    @Test
    fun `roles fail closed and reject mixed trusts wildcard names and multiple SANs`() {
        assertThat(serendipityRole(null)).isNull()
        assertThat(serendipityRole("relay")).isEqualTo(SerendipityRole.RELAY)
        assertThat(serendipityRole("gateway")).isEqualTo(SerendipityRole.GATEWAY)
        assertThatThrownBy { serendipityRole("web") }.isInstanceOf(IllegalArgumentException::class.java)
        val ingress = SerendipityTls(gatewayRoot.resolve("ingress"))
        assertThatThrownBy { ingress.requireIndependent(SerendipityTls(relayRoot.resolve("egress"))) }
            .isInstanceOf(IllegalArgumentException::class.java)
        val wrongUsage = relayCa.leaf(sandbox.resolve("wrong-usage"), RELAY_DNS, "serverAuth")
        assertThatThrownBy { SerendipityTls(wrongUsage).client(RELAY_DNS, GATEWAY_DNS) }
            .isInstanceOf(java.security.cert.CertificateException::class.java)
        for (names in listOf("*.devhub.svc.cluster.local", "$RELAY_DNS, DNS:other.devhub.svc.cluster.local", "")) {
            val dir = relayCa.leaf(Files.createTempDirectory(sandbox, "name-"), names, "clientAuth")
            assertThatThrownBy { SerendipityTls(dir).client(RELAY_DNS, GATEWAY_DNS) }
                .isInstanceOf(java.security.cert.CertificateException::class.java)
        }
    }

    private fun assertDenials(port: Int) {
        for ((method, path, additional, code) in denials()) {
            assertThat(raw(Socket("127.0.0.1", port), method, path, additional)).isEqualTo(code)
        }
    }

    private data class Denial(val method: String, val path: String, val headers: String = "", val status: Int)
    private fun denials() = listOf(
        Denial("GET", SERENDIPITY_PATH, status = 405),
        Denial("POST", "$SERENDIPITY_PATH?", status = 400),
        Denial("OPTIONS", "$SERENDIPITY_PATH?x=1", status = 400),
        Denial("POST", "$SERENDIPITY_PATH/", status = 404),
        Denial("POST", SERENDIPITY_PATH.replace("ideas", "idea%73"), status = 404),
        Denial("POST", "http://$SERENDIPITY_PUBLIC_HOST$SERENDIPITY_PATH", status = 404),
        Denial("POST", SERENDIPITY_PATH, "Origin: $SERENDIPITY_ORIGIN\r\n", 403),
        Denial("POST", SERENDIPITY_PATH, "CF-Worker: test\r\n", 403),
        Denial("POST", SERENDIPITY_PATH, "$VISITOR_IP: 192.0.2.1\r\n", 403),
        Denial("POST", SERENDIPITY_PATH, "$VISITOR_IP: 8.8.4.4\r\n$VISITOR_IP: 8.8.8.8\r\n", 403),
        Denial("OPTIONS", SERENDIPITY_PATH, status = 403),
    )

    private fun raw(socket: Socket, method: String, path: String, additional: String): Int = socket.use {
        it.soTimeout = 5_000
        val body = if (method == "POST") BODY else ""
        it.getOutputStream().write(("$method $path HTTP/1.1\r\nHost: $SERENDIPITY_PUBLIC_HOST\r\n" +
            "Origin: $SERENDIPITY_ORIGIN\r\nConnection: close\r\nContent-Type: application/json\r\n" +
            "Content-Length: ${body.toByteArray().size}\r\n$additional\r\n$body").toByteArray())
        it.getOutputStream().flush()
        requireNotNull(it.getInputStream().bufferedReader().readLine()).split(' ')[1].toInt()
    }

    private fun requestStatus(client: org.springframework.web.reactive.function.client.WebClient, target: URI,
                              method: HttpMethod = HttpMethod.OPTIONS): Int? =
        client.method(method).uri(target.resolve(SERENDIPITY_PATH))
            .header(HttpHeaders.HOST, SERENDIPITY_PUBLIC_HOST).header(HttpHeaders.ORIGIN, SERENDIPITY_ORIGIN)
            .header(HttpHeaders.ACCESS_CONTROL_REQUEST_METHOD, "POST")
            .header(HttpHeaders.ACCESS_CONTROL_REQUEST_HEADERS, "content-type")
            .exchangeToMono { reactor.core.publisher.Mono.just(it.statusCode()) }
            .map(HttpStatusCode::value).block(Duration.ofSeconds(5))

    private fun browser(relay: SerendipityListener) = WebTestClient.bindToServer()
        .baseUrl("http://127.0.0.1:${relay.port}")
        .defaultHeader(HttpHeaders.HOST, SERENDIPITY_PUBLIC_HOST)
        .defaultHeader(HttpHeaders.ORIGIN, SERENDIPITY_ORIGIN)
        .responseTimeout(Duration.ofSeconds(8)).build()

    private fun preflight(browser: WebTestClient) = browser.options().uri(SERENDIPITY_PATH)
        .header(HttpHeaders.ACCESS_CONTROL_REQUEST_METHOD, "POST")
        .header(HttpHeaders.ACCESS_CONTROL_REQUEST_HEADERS, "content-type").exchange()

    private fun post(browser: WebTestClient, cookie: String? = null, visitor: Boolean = false) =
        browser.post().uri(SERENDIPITY_PATH).headers {
            if (cookie != null) it.set(HttpHeaders.COOKIE, "$cookie; unrelated=fixture")
            if (visitor) it.set(VISITOR_IP, "8.8.4.4")
            it.set(HttpHeaders.AUTHORIZATION, "Bearer fixture")
            it.set("X-Forwarded-For", "198.51.100.1")
        }.contentType(MediaType.APPLICATION_JSON).bodyValue(BODY)

    private fun relay(server: SerendipityListener, root: Path = relayRoot): SerendipityListener {
        val target = URI.create("https://$GATEWAY_DNS:${server.port}")
        return startSerendipityRelay(root, 0, target, LoopbackResolver(target))
    }

    private fun gateway(web: WebFixture, root: Path = gatewayRoot): SerendipityListener =
        startSerendipityGateway("31".repeat(32), root, "127.0.0.1", 0, web.target, LoopbackResolver(web.target))

    private fun assertWire(wire: Wire, browser: Boolean, ip: Boolean) {
        assertThat(wire.method).isEqualTo("POST")
        assertThat(wire.path).isEqualTo(SERENDIPITY_PATH)
        assertThat(wire.version).isEqualTo("HTTP/1.1")
        assertThat(wire.body).isEqualTo(BODY)
        val expected = mutableSetOf("host", "content-type", "content-length")
        if (browser) expected.add(SERENDIPITY_CLIENT_HEADER.lowercase())
        if (ip) expected.add(SERENDIPITY_IP_HEADER.lowercase())
        val headers = wire.headers
        assertThat(headers.keys - "connection").containsExactlyInAnyOrderElementsOf(expected)
        assertThat(headers.values).allMatch { it.size == 1 }
        assertThat(headers["host"]).containsExactly("$WEB_DNS:8443")
        assertThat(headers["content-type"]).containsExactly("application/json")
        assertThat(headers["content-length"]).containsExactly(BODY.toByteArray().size.toString())
        headers["connection"]?.let { assertThat(it.single()).isIn("close", "keep-alive") }
        for (key in listOf(SERENDIPITY_CLIENT_HEADER, SERENDIPITY_IP_HEADER)) {
            headers[key.lowercase()]?.let { assertThat(it.single()).matches("[0-9a-f]{64}") }
        }
    }

    private inner class WebFixture(
        leaf: Path = webLeaf, serverName: String = WEB_DNS, expectedClient: String = GATEWAY_CLIENT_DNS,
    ) : AutoCloseable {
        val calls = AtomicInteger()
        val eligible = AtomicInteger()
        val last = AtomicReference<Wire>()
        @Volatile var drop = false
        private val server = HttpServer.create().host("127.0.0.1").port(0).protocol(HttpProtocol.HTTP11)
            .secure { it.sslContext(SerendipityTls(leaf).server(serverName, expectedClient)) }
            .handle { request, response ->
                request.receive().aggregate().asString().flatMap { body ->
                    val headers = request.requestHeaders().names().associate { it.lowercase() to request.requestHeaders().getAll(it) }
                    last.set(Wire(request.method().name(), request.uri(), request.version().text(), headers, body))
                    calls.incrementAndGet()
                    val canGenerate = headers.containsKey(SERENDIPITY_CLIENT_HEADER.lowercase()) &&
                        headers.containsKey(SERENDIPITY_IP_HEADER.lowercase())
                    if (canGenerate) eligible.incrementAndGet()
                    when {
                        drop -> {
                            response.withConnection { it.dispose() }
                            reactor.core.publisher.Mono.empty()
                        }
                        !canGenerate -> response.status(428).send().then()
                        else -> response.status(200).header(HttpHeaders.CONTENT_TYPE, "application/json")
                            .sendString(reactor.core.publisher.Mono.just(REPLY)).then()
                    }
                }
            }.bindNow()
        val target = URI.create("https://$WEB_DNS:${server.port()}")
        override fun close() = server.disposeNow()
    }

    private data class Wire(val method: String, val path: String, val version: String,
                            val headers: Map<String, List<String>>, val body: String)

    private class LoopbackResolver(private val target: URI) : AddressResolverGroup<InetSocketAddress>() {
        override fun newResolver(executor: EventExecutor) = object : AbstractAddressResolver<InetSocketAddress>(executor) {
            override fun doIsResolved(address: InetSocketAddress) = !address.isUnresolved
            private fun fixture(address: InetSocketAddress): InetSocketAddress {
                check(address.hostString == target.host && address.port == target.port)
                return InetSocketAddress(InetAddress.getByAddress(target.host, byteArrayOf(127, 0, 0, 1)), target.port)
            }
            override fun doResolve(address: InetSocketAddress, promise: Promise<InetSocketAddress>) {
                promise.setSuccess(fixture(address))
            }
            override fun doResolveAll(address: InetSocketAddress, promise: Promise<MutableList<InetSocketAddress>>) {
                promise.setSuccess(mutableListOf(fixture(address)))
            }
        }
    }

    private inner class Authority(private val root: Path, issuer: Authority? = null, commonName: String = root.fileName.toString()) {
        val cert: Path = root.resolve("ca.crt")
        private val key = root.resolve("ca.key")
        private val config = root.resolve("ca.cnf")
        init {
            Files.createDirectories(root)
            Files.writeString(config, "[req]\ndistinguished_name=dn\nx509_extensions=ca\n[dn]\n[ca]\n" +
                "basicConstraints=critical,CA:true\nkeyUsage=critical,keyCertSign,cRLSign\n")
            val subject = "/CN=Test $commonName"
            if (issuer == null) {
                openssl("req", "-new", "-x509", "-newkey", "rsa:2048", "-nodes", "-subj", subject,
                    "-config", config.toString(), "-days", "3", "-keyout", key.toString(), "-out", cert.toString())
            } else {
                val csr = root.resolve("ca.csr").toString()
                openssl("req", "-new", "-newkey", "rsa:2048", "-nodes", "-subj", subject,
                    "-keyout", key.toString(), "-out", csr)
                openssl("x509", "-req", "-in", csr, "-CA", issuer.cert.toString(), "-CAkey", issuer.key.toString(),
                    "-set_serial", serial.incrementAndGet().toString(), "-extfile", config.toString(),
                    "-extensions", "ca", "-days", "2", "-out", cert.toString())
            }
        }

        fun reissue(path: Path, commonName: String = "Reissued fixture"): Path {
            openssl("req", "-new", "-x509", "-key", key.toString(), "-subj", "/CN=Test $commonName",
                "-config", config.toString(), "-days", "3", "-out", path.toString())
            return path
        }
        fun leaf(dir: Path, name: String, usage: String, expired: Boolean = false): Path {
            Files.createDirectories(dir)
            val csr = dir.resolve("leaf.csr")
            val privateKey = dir.resolve("private.pem")
            val extensions = dir.resolve("leaf.cnf")
            val san = if (name.isBlank()) "" else "subjectAltName=DNS:$name\n"
            Files.writeString(extensions, "basicConstraints=critical,CA:false\nkeyUsage=critical,digitalSignature\n" +
                "extendedKeyUsage=$usage\n$san")
            openssl("req", "-new", "-newkey", "rsa:2048", "-nodes",
                "-subj", "/CN=$RELAY_DNS", "-keyout", privateKey.toString(), "-out", csr.toString())
            openssl("pkcs8", "-topk8", "-nocrypt", "-in", privateKey.toString(), "-out", dir.resolve("tls.key").toString())
            val crt = dir.resolve("tls.crt").toString()
            if (expired) {
                val config = dir.resolve("expired.cnf")
                Files.writeString(dir.resolve("index.txt"), "")
                Files.writeString(dir.resolve("serial"), "01\n")
                Files.writeString(config, """
                    [ca]
                    default_ca=test
                    [test]
                    database="$dir/index.txt"
                    new_certs_dir="$dir"
                    certificate="$cert"
                    private_key="$key"
                    serial="$dir/serial"
                    default_md=sha256
                    policy=leaf
                    [leaf]
                    commonName=supplied
                """.trimIndent())
                openssl("ca", "-batch", "-notext", "-config", config.toString(), "-startdate", "200101000000Z",
                    "-enddate", "200102000000Z", "-extfile", extensions.toString(), "-in", csr.toString(), "-out", crt)
            } else openssl("x509", "-req", "-in", csr.toString(), "-CA", cert.toString(), "-CAkey", key.toString(),
                "-set_serial", serial.incrementAndGet().toString(), "-days", "2", "-extfile", extensions.toString(), "-out", crt)
            Files.copy(cert, dir.resolve("ca.crt"))
            return dir
        }
        private fun openssl(vararg args: String) {
            val process = ProcessBuilder("openssl", *args).redirectError(ProcessBuilder.Redirect.DISCARD)
                .redirectOutput(ProcessBuilder.Redirect.DISCARD).start()
            check(process.waitFor(10, TimeUnit.SECONDS) && process.exitValue() == 0) { "Synthetic certificate generation failed." }
        }
    }

    private companion object {
        const val BODY = """{"keywords":["한글","유리","종이"]}"""
        const val REPLY = """{"title":"fixture","description":"fixture result","model":"fixture model"}"""
    }
}
