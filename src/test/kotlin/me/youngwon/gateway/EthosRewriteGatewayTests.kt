package me.youngwon.gateway

import io.netty.buffer.Unpooled
import io.netty.resolver.AbstractAddressResolver
import io.netty.resolver.AddressResolverGroup
import io.netty.util.concurrent.EventExecutor
import io.netty.util.concurrent.Promise
import java.io.BufferedInputStream
import java.io.ByteArrayOutputStream
import java.io.InputStream
import java.net.InetSocketAddress
import java.net.Socket
import java.net.URI
import java.time.Duration
import java.util.concurrent.Executors
import java.util.concurrent.LinkedBlockingQueue
import java.util.concurrent.TimeUnit.SECONDS
import java.util.concurrent.atomic.AtomicInteger
import java.util.concurrent.atomic.AtomicReference
import org.assertj.core.api.Assertions.assertThat
import org.junit.jupiter.api.AfterAll
import org.junit.jupiter.api.BeforeEach
import org.junit.jupiter.api.Test
import org.junit.jupiter.api.extension.ExtendWith
import org.springframework.boot.test.context.SpringBootTest
import org.springframework.boot.test.context.TestConfiguration
import org.springframework.boot.test.system.CapturedOutput
import org.springframework.boot.test.system.OutputCaptureExtension
import org.springframework.boot.test.web.server.LocalServerPort
import org.springframework.context.annotation.Bean
import org.springframework.context.annotation.Import
import org.springframework.core.Ordered
import org.springframework.core.annotation.Order
import org.springframework.core.io.buffer.DataBuffer
import org.springframework.http.HttpHeaders
import org.springframework.http.HttpMethod
import org.springframework.http.HttpStatus
import org.springframework.http.MediaType
import org.springframework.http.server.reactive.ServerHttpRequestDecorator
import org.springframework.mock.http.server.reactive.MockServerHttpRequest
import org.springframework.mock.web.server.MockServerWebExchange
import org.springframework.test.annotation.DirtiesContext
import org.springframework.test.context.DynamicPropertyRegistry
import org.springframework.test.context.DynamicPropertySource
import org.springframework.test.context.bean.override.convention.TestBean
import org.springframework.test.web.reactive.server.WebTestClient
import org.springframework.web.server.WebFilter
import reactor.core.publisher.Flux
import reactor.core.publisher.Mono
import reactor.core.publisher.SignalType
import reactor.netty.http.server.HttpServer
import reactor.netty.http.server.HttpServerResponse

@SpringBootTest(webEnvironment = SpringBootTest.WebEnvironment.RANDOM_PORT)
@ExtendWith(OutputCaptureExtension::class)
@Import(EthosRewriteGatewayTests.BodySubscriptionProbe::class)
class EthosRewriteGatewayTests(@param:LocalServerPort private val port: Int) {
    @TestBean(methodName = "ethosLoopbackGateway", enforceOverride = true)
    private lateinit var ethosRewriteGateway: EthosRewriteGateway

    private val client = WebTestClient.bindToServer()
        .baseUrl("http://127.0.0.1:$port")
        .responseTimeout(Duration.ofSeconds(33))
        .build()

    @BeforeEach
    fun reset() {
        requests.clear()
        cancelled.clear()
        bodySubscriptions.set(0)
        reply.set(::success)
    }

    @Test
    fun `rewrites only through the fixed DevHub path with regenerated authorization and headers`() {
        post(headers = {
            set(HttpHeaders.COOKIE, "session=ethos-fixture-cookie")
            set("Forwarded", "host=other.invalid")
            set("X-Forwarded-Host", "other.invalid")
            set("X-User-Id", "ethos-fixture-user")
            set("X-Devhub-Mcp-Subject", "ethos-fixture-owner")
            set("X-Devhub-Mcp-Scopes", "ethos-fixture-scope")
            set("X-Internal-Authorization", "ethos-fixture-forgery")
        }).expectStatus().isOk
            .expectHeader().valueEquals(HttpHeaders.CACHE_CONTROL, "no-store")
            .expectBody().json(SUCCESS)

        val actual = takeRequest()
        assertThat(actual.method).isEqualTo("POST")
        assertThat(actual.path).isEqualTo(EthosRewriteGateway.INTERNAL_PATH)
        assertThat(actual.header(HttpHeaders.HOST).single() == homeOrigin.rawAuthority).isTrue()
        assertThat(actual.body).isEqualTo(INPUT)
        assertThat(actual.header(HttpHeaders.AUTHORIZATION)).containsExactly("Bearer $INTERNAL_TOKEN")
        assertThat(actual.header(EthosRewriteGateway.CLIENT_HEADER)).containsExactly(CLIENT_ID)
        assertThat(actual.header(HttpHeaders.CONTENT_TYPE)).containsExactly(MediaType.APPLICATION_JSON_VALUE)
        assertThat(actual.header(HttpHeaders.CACHE_CONTROL)).containsExactly("no-store")
        assertThat(actual.headerNames).doesNotContain(
            "cookie", "forwarded", "x-forwarded-host", "x-user-id", "x-devhub-mcp-subject",
            "x-devhub-mcp-scopes", "x-internal-authorization",
        )
    }

    @Test
    fun `reserves the route for the exact authority path and method without browser CORS`() {
        post(headers = { set(HttpHeaders.HOST, "other.invalid"); set("X-Forwarded-Host", HOST) })
            .expectStatus().isNotFound
        post(headers = { set(HttpHeaders.HOST, "$HOST:8081") }).expectStatus().isNotFound
        post(headers = { set(HttpHeaders.HOST, "portfolio-api.youngwon.me") }).expectStatus().isNotFound
        post(path = "$PATH?fixture=1").expectStatus().isBadRequest
        postRaw(path = "$PATH?").assertStatus(400)
        postRaw(path = "http://other.invalid:8081$PATH").assertStatus(400)
        for (path in listOf("$PATH/", "$PATH;v=1", PATH.replace("rewrite", "rewrit%65"), "/api/rewrite",
            EthosRewriteGateway.INTERNAL_PATH)) {
            assertThat(postRaw(path = path).status).isBetween(400, 499)
        }
        client.method(HttpMethod.OPTIONS).uri(PATH).header(HttpHeaders.HOST, HOST)
            .header(HttpHeaders.ORIGIN, "https://devhub.youngwon.me")
            .header(HttpHeaders.ACCESS_CONTROL_REQUEST_METHOD, "POST")
            .exchange().expectStatus().isEqualTo(405)
            .expectHeader().doesNotExist(HttpHeaders.ACCESS_CONTROL_ALLOW_ORIGIN)
        post(headers = { set(HttpHeaders.ORIGIN, "https://devhub.youngwon.me") })
            .expectStatus().isForbidden.expectHeader().doesNotExist(HttpHeaders.ACCESS_CONTROL_ALLOW_ORIGIN)
        assertThat(requests).isEmpty()
    }

    @Test
    fun `origin variants or incomplete keys close the route before reading the body`() {
        fun assertClosed(origin: URI, service: String, internal: String) {
            val gateway = EthosRewriteGateway(origin, service, internal)
            val request = MockServerHttpRequest.post("https://$HOST$PATH").header(HttpHeaders.HOST, HOST)
                .header(HttpHeaders.AUTHORIZATION, "Bearer $SERVICE_TOKEN").header(EthosRewriteGateway.CLIENT_HEADER, CLIENT_ID)
                .body(Flux.defer { throw AssertionError("Closed Ethos route subscribed to the request body") })
            val exchange = MockServerWebExchange.from(request)

            gateway.filter(exchange) { Mono.error(AssertionError("Closed Ethos route fell through")) }
                .block(Duration.ofSeconds(1))
            assertThat(exchange.response.statusCode).isEqualTo(HttpStatus.NOT_FOUND)
            assertThat(exchange.response.headers.cacheControl).isEqualTo("no-store")
        }

        val otherScheme = if (homeOrigin.scheme == "http") "https" else "http"
        val otherPort = if (homeOrigin.port == 65535) 65534 else homeOrigin.port + 1
        val variants = listOf(
            URI("$otherScheme://${homeOrigin.rawAuthority}"),
            URI("${homeOrigin.scheme}://${homeOrigin.host}:$otherPort"),
            URI("${homeOrigin.scheme}://${homeOrigin.host}.:${homeOrigin.port}"),
            URI("$homeOrigin/"),
            URI("http://127.0.0.1:80"),
        )
        variants.forEach { assertClosed(it, SERVICE_TOKEN, INTERNAL_TOKEN) }
        assertClosed(homeOrigin, "", INTERNAL_TOKEN)
        assertClosed(homeOrigin, SERVICE_TOKEN, "")
        assertClosed(homeOrigin, SERVICE_TOKEN, SERVICE_TOKEN)
    }

    @Test
    fun `requires the independent service token and single well formed request headers`() {
        post(headers = { remove(HttpHeaders.AUTHORIZATION) }).expectStatus().isUnauthorized
        post(headers = { setBearerAuth(INTERNAL_TOKEN) }).expectStatus().isUnauthorized
        post(headers = { setBearerAuth("wrong-token") }).expectStatus().isUnauthorized
        post(headers = { set(EthosRewriteGateway.CLIENT_HEADER, "A".repeat(64)) }).expectStatus().isBadRequest
        postRaw(extraHeaders = listOf("Authorization: Bearer $SERVICE_TOKEN")).assertStatus(400)
        postRaw(extraHeaders = listOf("x-ethos-client: $CLIENT_ID")).assertStatus(400)
        postRaw(extraHeaders = listOf("Host: other.invalid")).assertStatus(400)
        postRaw(extraHeaders = listOf("Content-Type: application/json")).assertStatus(400)
        post(headers = { set(HttpHeaders.CONTENT_ENCODING, "gzip") }).expectStatus().isEqualTo(415)
        post(headers = { setContentType(MediaType.TEXT_PLAIN) }).expectStatus().isEqualTo(415)
        assertThat(requests).isEmpty()
    }

    @Test
    fun `limits streamed bytes after authentication`() {
        val within = INPUT + " ".repeat(2048 - INPUT.toByteArray().size)
        post(within).expectStatus().isOk
        val response = postRaw(body = within, chunked = true)
        response.assertStatus(200)
        assertThat(response.body).isEqualTo(SUCCESS)
        assertThat(takeRequest().body.toByteArray()).hasSize(2048)
        assertThat(takeRequest().body.toByteArray()).hasSize(2048)

        postRaw(body = "$within ", chunked = true).assertError(413)
        assertThat(bodySubscriptions.get()).isEqualTo(3)
        assertThat(requests).isEmpty()
    }

    @Test
    fun `rejects an excessive declared length before authentication or body subscription`() {
        openSocket().use { socket ->
            writePartialRequest(socket, token = null, framingHeader = "Content-Length: 2049", bodyPrefix = "")
            readRawResponse(socket).assertError(413)
        }
        assertThat(bodySubscriptions.get()).isZero()
        assertThat(requests).isEmpty()
    }

    @Test
    fun `returns a complete authentication error before subscribing to an unfinished chunked body`() {
        for (prefix in listOf("", "8\r\n{")) {
            openSocket().use { socket ->
                writePartialRequest(socket, token = null, framingHeader = "Transfer-Encoding: chunked", bodyPrefix = prefix)
                readRawResponse(socket).assertError(401)
            }
        }
        assertThat(bodySubscriptions.get()).isZero()
        assertThat(requests).isEmpty()
    }

    @Test
    fun `bounds a stalled client body before using the upstream`() {
        openSocket().use { socket ->
            writePartialRequest(socket)
            readRawResponse(socket).assertError(408)
        }
        assertThat(requests).isEmpty()
    }

    @Test
    fun `rejects forged credentials and invalid client headers without reading a partial body`() {
        val sockets = (1..16).map { openSocket().also { writePartialRequest(it, token = null) } }
        try {
            post().expectStatus().isOk
            assertThat(takeRequest().path).isEqualTo(EthosRewriteGateway.INTERNAL_PATH)
            sockets.forEach { readRawResponse(it).assertError(401) }
        } finally {
            sockets.forEach(Socket::close)
        }
        openSocket().use { socket ->
            writePartialRequest(socket, clientId = "invalid")
            readRawResponse(socket).assertError(400)
        }
        assertThat(bodySubscriptions.get()).isEqualTo(1)
        assertThat(requests).isEmpty()
    }

    @Test
    @DirtiesContext(methodMode = DirtiesContext.MethodMode.AFTER_METHOD)
    fun `exhausting credential failure budget leaves the authenticated request budget available`() {
        val callers = Executors.newFixedThreadPool(16)
        val statuses = try {
            val attempts = (1..240).map { callers.submit<Int> { postRaw(token = INTERNAL_TOKEN).status } }
            attempts.map { it.get(8, SECONDS) }
        } finally {
            callers.shutdownNow()
        }
        assertThat(statuses).contains(401, 503).allMatch { it == 401 || it == 503 }
        assertThat(requests).isEmpty()
        post().expectStatus().isOk
        assertThat(takeRequest().path).isEqualTo(EthosRewriteGateway.INTERNAL_PATH)
    }

    @Test
    fun `validates JSON shape and separate Unicode length units`() {
        val supplementary = "𐐀"
        post("""{"keyword":"${supplementary.repeat(24)}","prompt":"${supplementary.repeat(90)}"}""")
            .expectStatus().isOk
        takeRequest()
        val invalidBodies = listOf(
            """{"keyword":"${supplementary.repeat(25)}","prompt":"fixture"}""",
            """{"keyword":"fixture","prompt":"${supplementary.repeat(90)}x"}""",
            """{"keyword":"fixture","prompt":"fixture","tools":[]}""",
            """{"keyword":"fixture","keyword":"second","prompt":"fixture"}""",
            """{"keyword":7,"prompt":"fixture"}""",
            """{"keyword":"\uD800","prompt":"fixture"}""",
            "$INPUT {}",
        )
        for (body in invalidBodies) post(body).expectStatus().isBadRequest
        assertThat(requests).isEmpty()
    }

    @Test
    fun `preserves safe statuses and numeric Retry-After without forwarding error details`(output: CapturedOutput) {
        val unsafe = "ethos-nonpublic-fixture-detail"
        for (status in listOf(400, 408, 413, 415, 422, 429, 503, 504, 401, 403, 302, 500)) {
            reply.set { response ->
                response.status(status).header(HttpHeaders.RETRY_AFTER, "3600")
                    .header(HttpHeaders.SET_COOKIE, "internal=fixture")
                    .header(HttpHeaders.LOCATION, "http://127.0.0.1:${upstream.port()}/unexpected-fixture")
                    .sendString(Mono.just(unsafe)).then()
            }
            val expected = if (status in listOf(401, 403, 302, 500)) 502 else status
            val result = post().expectStatus().isEqualTo(expected)
                .expectHeader().valueEquals(HttpHeaders.CACHE_CONTROL, "no-store")
                .expectHeader().doesNotExist(HttpHeaders.LOCATION)
                .expectHeader().doesNotExist(HttpHeaders.SET_COOKIE)
            if (status == 429 || status == 503) result.expectHeader().valueEquals(HttpHeaders.RETRY_AFTER, "3600")
            else result.expectHeader().doesNotExist(HttpHeaders.RETRY_AFTER)
            result.expectBody().json(ERROR)
            assertThat(takeRequest().path).isEqualTo(EthosRewriteGateway.INTERNAL_PATH)
        }
        for (values in listOf(listOf("3601"), listOf("Wed, 21 Oct 2015 07:28:00 GMT"), listOf("1", "2"))) {
            reply.set { response ->
                values.forEach { response.addHeader(HttpHeaders.RETRY_AFTER, it) }
                response.status(429).sendString(Mono.just(unsafe)).then()
            }
            post().expectStatus().isEqualTo(429).expectHeader().doesNotExist(HttpHeaders.RETRY_AFTER)
            takeRequest()
        }
        post("""{"keyword":"$unsafe","prompt": }""").expectStatus().isBadRequest
        post(headers = { setBearerAuth(unsafe) }).expectStatus().isUnauthorized
        post(path = "$PATH?query=$unsafe").expectStatus().isBadRequest
        assertThat(requests).isEmpty()
        assertThat(output.all).doesNotContain(unsafe, "ethos-fixture-only-input", SERVICE_TOKEN, INTERNAL_TOKEN, CLIENT_ID)
    }

    @Test
    fun `bounds response chunks and admits only a Qwen rewrite response`() {
        reply.set { response ->
            response.header(HttpHeaders.CONTENT_TYPE, MediaType.APPLICATION_JSON_VALUE)
                .sendString(Flux.just(SUCCESS, " ".repeat(1024 - SUCCESS.toByteArray().size))).then()
        }
        post().expectStatus().isOk.expectHeader().valueEquals(HttpHeaders.CONTENT_LENGTH, "1024")
        for (body in listOf("$SUCCESS${" ".repeat(1024)}", """{"keyword":"fixture","source":"other"}""",
            """{"keyword":"fixture","source":"qwen","private":"fixture"}""", "{")) {
            reply.set { response ->
                response.header(HttpHeaders.CONTENT_TYPE, MediaType.APPLICATION_JSON_VALUE)
                    .sendString(Flux.just(body.take(10), body.drop(10))).then()
            }
            post().expectStatus().isEqualTo(502).expectBody().json(ERROR)
        }
        reply.set(::success)
        post().expectStatus().isOk
    }

    @Test
    fun `fails fast under load and releases the upstream when clients disconnect`() {
        reply.set(::stalledSuccess)
        val clients = (1..4).map { openSocket().also { socket -> writeRequest(socket, INPUT) } }
        try {
            repeat(4) { takeRequest() }
            post().expectStatus().isEqualTo(503).expectHeader().valueEquals(HttpHeaders.RETRY_AFTER, "1")
            assertThat(requests).isEmpty()
        } finally {
            clients.forEach(Socket::close)
        }
        repeat(4) { assertThat(cancelled.poll(4, SECONDS)).isEqualTo(SignalType.CANCEL) }
        reply.set(::success)
        post().expectStatus().isOk
    }

    @Test
    fun `terminates a stalled response body at the Gateway deadline`() {
        reply.set(::stalledSuccess)
        val start = System.nanoTime()
        post().expectStatus().isEqualTo(504)
            .expectHeader().valueEquals(HttpHeaders.CACHE_CONTROL, "no-store")
            .expectBody().json(ERROR)
        assertThat(Duration.ofNanos(System.nanoTime() - start)).isBetween(Duration.ofSeconds(27), Duration.ofSeconds(31))
        assertThat(cancelled.poll(4, SECONDS)).isEqualTo(SignalType.CANCEL)
        assertThat(takeRequest().path).isEqualTo(EthosRewriteGateway.INTERNAL_PATH)
        assertThat(requests).isEmpty()
    }

    @Test
    fun `internal credentials and Ethos headers do not flow through other routes`() {
        client.get().uri("/healthz").header(HttpHeaders.HOST, HOST)
            .header(HttpHeaders.AUTHORIZATION, "Bearer $INTERNAL_TOKEN")
            .header(EthosRewriteGateway.CLIENT_HEADER, CLIENT_ID)
            .exchange().expectStatus().isOk
        val health = takeRequest()
        assertThat(health.path).isEqualTo("/healthz")
        assertThat(health.header(HttpHeaders.AUTHORIZATION)).isEmpty()
        assertThat(health.header(EthosRewriteGateway.CLIENT_HEADER)).isEmpty()
        client.get().uri("/api/summary").header(HttpHeaders.HOST, HOST)
            .header(HttpHeaders.AUTHORIZATION, "Bearer $INTERNAL_TOKEN")
            .exchange().expectStatus().isUnauthorized
        assertThat(requests).isEmpty()
    }

    private fun post(
        body: String = INPUT,
        path: String = PATH,
        headers: HttpHeaders.() -> Unit = {},
    ): WebTestClient.ResponseSpec = client.post().uri(path).headers {
        it.set(HttpHeaders.HOST, HOST)
        it.setBearerAuth(SERVICE_TOKEN)
        it.set(EthosRewriteGateway.CLIENT_HEADER, CLIENT_ID)
        it.contentType = MediaType.APPLICATION_JSON
        it.headers()
    }.bodyValue(body).exchange()

    private fun openSocket() = Socket("127.0.0.1", port).apply { soTimeout = 5000 }

    private fun writePartialRequest(
        socket: Socket,
        token: String? = SERVICE_TOKEN,
        clientId: String = CLIENT_ID,
        framingHeader: String = "Content-Length: 2048",
        bodyPrefix: String = "{",
    ) {
        val headers = buildString {
            append("POST $PATH HTTP/1.1\r\nHost: $HOST\r\nConnection: close\r\n")
            append("Content-Type: application/json\r\n$framingHeader\r\n")
            append("X-Ethos-Client: $clientId\r\n")
            if (token != null) append("Authorization: Bearer $token\r\n")
            append("\r\n$bodyPrefix")
        }
        socket.getOutputStream().write(headers.toByteArray())
    }

    private fun postRaw(
        body: String = INPUT,
        path: String = PATH,
        chunked: Boolean = false,
        extraHeaders: List<String> = emptyList(),
        token: String? = SERVICE_TOKEN,
    ): RawResponse = openSocket().use { socket ->
        writeRequest(socket, body, path, chunked, extraHeaders, token)
        readRawResponse(socket)
    }

    private fun readRawResponse(socket: Socket): RawResponse {
        val input = BufferedInputStream(socket.getInputStream())
        val statusLine = input.readHttpLine().split(' ', limit = 3)
        check(statusLine.size == 3 && statusLine[0] == "HTTP/1.1") { "Invalid HTTP response status line" }
        val headers = HttpHeaders()
        generateSequence { input.readHttpLine().takeIf(String::isNotEmpty) }.forEach { line ->
            val colon = line.indexOf(':')
            check(colon > 0) { "Invalid HTTP response header" }
            headers.add(line.substring(0, colon), line.substring(colon + 1).trim())
        }
        check(!headers.containsHeader(HttpHeaders.TRANSFER_ENCODING)) { "Expected Content-Length framing" }
        val length = headers[HttpHeaders.CONTENT_LENGTH]?.singleOrNull()?.toIntOrNull()
        check(length != null && length >= 0) { "Expected one valid Content-Length" }
        val body = input.readNBytes(length)
        assertThat(body).describedAs("complete Content-Length response body").hasSize(length)
        return RawResponse(statusLine[1].toInt(), headers, body.toString(Charsets.UTF_8))
    }

    private fun InputStream.readHttpLine(): String {
        val bytes = ByteArrayOutputStream()
        while (true) {
            val next = read()
            check(next >= 0 && next != '\n'.code) { "Incomplete HTTP response line" }
            if (next == '\r'.code) {
                check(read() == '\n'.code) { "Expected CRLF in HTTP response" }
                return bytes.toString(Charsets.ISO_8859_1)
            }
            bytes.write(next)
        }
    }

    private fun writeRequest(
        socket: Socket,
        body: String,
        path: String = PATH,
        chunked: Boolean = false,
        extraHeaders: List<String> = emptyList(),
        token: String? = SERVICE_TOKEN,
    ) {
        val bytes = body.toByteArray()
        val wire = ByteArrayOutputStream()
        wire.write(buildString {
            append("POST $path HTTP/1.1\r\nHost: $HOST\r\nConnection: close\r\n")
            append("Content-Type: application/json\r\nX-Ethos-Client: $CLIENT_ID\r\n")
            if (token != null) append("Authorization: Bearer $token\r\n")
            if (chunked) append("Transfer-Encoding: chunked\r\n")
            else append("Content-Length: ${bytes.size}\r\n")
            extraHeaders.forEach { append("$it\r\n") }
            append("\r\n")
        }.toByteArray())
        if (chunked) {
            bytes.asList().chunked(512).forEach { chunk ->
                wire.write("${chunk.size.toString(16)}\r\n".toByteArray())
                wire.write(chunk.toByteArray())
                wire.write("\r\n".toByteArray())
            }
            wire.write("0\r\n\r\n".toByteArray())
        } else {
            wire.write(bytes)
        }
        wire.writeTo(socket.getOutputStream())
        socket.getOutputStream().flush()
    }

    private fun takeRequest() = checkNotNull(requests.poll(4, SECONDS)) { "missing loopback request" }

    private class RawResponse(val status: Int, val headers: HttpHeaders, val body: String) {
        fun assertStatus(expected: Int) {
            assertThat(status).isEqualTo(expected)
            assertThat(headers.cacheControl).isEqualTo("no-store")
            assertThat(headers.contentType).isEqualTo(MediaType.APPLICATION_JSON)
        }

        fun assertError(expected: Int) {
            assertStatus(expected)
            assertThat(body).isEqualTo(ERROR)
        }
    }

    @TestConfiguration(proxyBeanMethods = false)
    class BodySubscriptionProbe {
        @Bean
        @Order(Ordered.HIGHEST_PRECEDENCE)
        fun observeEthosBodySubscriptions(): WebFilter = WebFilter { exchange, chain ->
            if (exchange.request.uri.rawPath != PATH) return@WebFilter chain.filter(exchange)
            val request = object : ServerHttpRequestDecorator(exchange.request) {
                override fun getBody(): Flux<DataBuffer> = Flux.defer {
                    bodySubscriptions.incrementAndGet()
                    super.getBody()
                }
            }
            chain.filter(exchange.mutate().request(request).build())
        }
    }

    private class UpstreamRequest(val method: String, val path: String, val body: String, val headers: Map<String, List<String>>) {
        val headerNames get() = headers.keys
        fun header(name: String) = headers[name.lowercase()].orEmpty()
    }

    companion object {
        private const val HOST = EthosRewriteGateway.HOST
        private const val PATH = EthosRewriteGateway.PUBLIC_PATH
        private val SERVICE_TOKEN = "a".repeat(64)
        private val INTERNAL_TOKEN = "b".repeat(64)
        private val CLIENT_ID = "c".repeat(64)
        private const val INPUT = """{"keyword":"표현","prompt":"ethos-fixture-only-input"}"""
        private const val SUCCESS = """{"keyword":"다듬은 표현","source":"qwen"}"""
        private const val ERROR = """{"error":"ethos_rewrite_failed"}"""
        private val homeOrigin = URI.create(EthosRewriteGateway.HOME_ORIGIN)
        private val requests = LinkedBlockingQueue<UpstreamRequest>()
        private val bodySubscriptions = AtomicInteger()
        private val cancelled = LinkedBlockingQueue<SignalType>()
        private val reply = AtomicReference<(HttpServerResponse) -> Mono<Void>>(::success)
        private val upstream = HttpServer.create().host("127.0.0.1").port(0).handle { request, response ->
            request.receive().aggregate().asString().defaultIfEmpty("").flatMap { body ->
                val headers = request.requestHeaders().groupBy({ it.key.lowercase() }, { it.value })
                requests.add(UpstreamRequest(request.method().name(), request.uri(), body, headers))
                if (request.uri() == EthosRewriteGateway.INTERNAL_PATH) reply.get()(response) else success(response)
            }
        }.bindNow()

        private val loopbackResolver = object : AddressResolverGroup<InetSocketAddress>() {
            override fun newResolver(executor: EventExecutor) = object : AbstractAddressResolver<InetSocketAddress>(executor) {
                override fun doIsResolved(address: InetSocketAddress): Boolean = !address.isUnresolved

                private fun fixtureAddress(requested: InetSocketAddress): InetSocketAddress {
                    check(requested.hostString == homeOrigin.host && requested.port == homeOrigin.port) {
                        "The Ethos transport requested an unexpected destination"
                    }
                    return InetSocketAddress("127.0.0.1", upstream.port())
                }

                override fun doResolve(address: InetSocketAddress, promise: Promise<InetSocketAddress>) {
                    promise.setSuccess(fixtureAddress(address))
                }

                override fun doResolveAll(address: InetSocketAddress, promise: Promise<MutableList<InetSocketAddress>>) {
                    promise.setSuccess(mutableListOf(fixtureAddress(address)))
                }
            }
        }

        @JvmStatic
        fun ethosLoopbackGateway() = EthosRewriteGateway(
            homeOrigin, SERVICE_TOKEN, INTERNAL_TOKEN, loopbackResolver,
        )

        private fun success(response: HttpServerResponse): Mono<Void> =
            response.header(HttpHeaders.CONTENT_TYPE, MediaType.APPLICATION_JSON_VALUE)
                .sendString(Mono.just(SUCCESS)).then()

        private fun stalledSuccess(response: HttpServerResponse): Mono<Void> {
            val body = Flux.concat(Mono.fromSupplier { Unpooled.copiedBuffer("{", Charsets.UTF_8) }, Flux.never())
            return response.header(HttpHeaders.CONTENT_TYPE, MediaType.APPLICATION_JSON_VALUE)
                .send(body.doFinally { cancelled.add(it) }) { true }.then()
        }

        @JvmStatic
        @DynamicPropertySource
        fun configure(registry: DynamicPropertyRegistry) {
            registry.add("gateway.devhub.base-url") { "http://127.0.0.1:${upstream.port()}" }
            registry.add("gateway.devhub.ethos.service-token") { SERVICE_TOKEN }
            registry.add("gateway.devhub.ethos.internal-token") { INTERNAL_TOKEN }
        }

        @JvmStatic
        @AfterAll
        fun stop() {
            upstream.disposeNow()
            loopbackResolver.close()
        }
    }
}
