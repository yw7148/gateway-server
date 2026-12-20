package me.youngwon.gateway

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
import java.time.Duration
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
                    init(managers.keyManagers, trust.trustManagers, null)
                }
                    for ((method, path, additional, code) in denials()) {
                    val socket = ssl.socketFactory.createSocket("127.0.0.1", gateway.port)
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
                    for (tls in listOf(missing, wrong, stale, foreign)) {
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

    private fun gateway(web: WebFixture): SerendipityListener =
        startSerendipityGateway("31".repeat(32), gatewayRoot, "127.0.0.1", 0, web.target, LoopbackResolver(web.target))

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

    private inner class Authority(private val root: Path) {
        val cert: Path = root.resolve("ca.crt")
        private val key = root.resolve("ca.key")
        init {
            Files.createDirectories(root)
            val config = root.resolve("ca.cnf")
            Files.writeString(config, "[req]\ndistinguished_name=dn\nx509_extensions=ca\n[dn]\n[ca]\n" +
                "basicConstraints=critical,CA:true\nkeyUsage=critical,keyCertSign,cRLSign\n")
            openssl("req", "-new", "-x509", "-newkey", "rsa:2048", "-nodes",
                "-subj", "/CN=Test ${root.fileName}", "-config", config.toString(), "-days", "3",
                "-keyout", key.toString(), "-out", cert.toString())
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
