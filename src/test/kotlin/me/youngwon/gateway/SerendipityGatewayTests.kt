package me.youngwon.gateway

import java.net.URI
import java.time.Duration
import java.util.concurrent.atomic.AtomicReference
import org.assertj.core.api.Assertions.assertThat
import org.junit.jupiter.api.AfterAll
import org.junit.jupiter.api.BeforeEach
import org.junit.jupiter.api.Test
import org.springframework.boot.test.context.SpringBootTest
import org.springframework.boot.test.web.server.LocalServerPort
import org.springframework.http.HttpHeaders
import org.springframework.http.HttpMethod
import org.springframework.http.MediaType
import org.springframework.test.context.ActiveProfiles
import org.springframework.test.context.DynamicPropertyRegistry
import org.springframework.test.context.DynamicPropertySource
import org.springframework.test.web.reactive.server.WebTestClient
import reactor.core.publisher.Flux
import reactor.core.publisher.Mono
import reactor.netty.http.server.HttpServer

@SpringBootTest(webEnvironment = SpringBootTest.WebEnvironment.RANDOM_PORT)
class SerendipityGatewayTests(@param:LocalServerPort private val port: Int) {
    private val client = WebTestClient.bindToServer()
        .baseUrl("http://127.0.0.1:$port")
        .defaultHeader(HttpHeaders.HOST, "devhub-api.youngwon.me:$port")
        .responseTimeout(Duration.ofSeconds(30))
        .build()

    @BeforeEach
    fun reset() {
        captured.set(null)
        upstreamReply.set(Reply(200))
    }

    @Test
    fun `preflight allows only the web origin post and content type and stays at Gateway`() {
        preflight(ORIGIN, "POST", "content-type")
            .expectStatus().isOk
            .expectHeader().valueEquals(HttpHeaders.ACCESS_CONTROL_ALLOW_ORIGIN, ORIGIN)
            .expectHeader().valueEquals(HttpHeaders.ACCESS_CONTROL_ALLOW_METHODS, "POST")
            .expectHeader().valueEquals(HttpHeaders.ACCESS_CONTROL_ALLOW_HEADERS, "Content-Type")
            .expectHeader().doesNotExist(HttpHeaders.ACCESS_CONTROL_ALLOW_CREDENTIALS)
            .expectBody().isEmpty

        for ((origin, method, headers) in listOf(
            Triple("https://other.youngwon.me", "POST", "content-type"),
            Triple("http://localhost:5173", "POST", "content-type"),
            Triple(ORIGIN, "PUT", "content-type"),
            Triple(ORIGIN, "POST", "content-type,authorization"),
            Triple(ORIGIN, "POST", "content-type,$SERENDIPITY_CLIENT_HEADER"),
            Triple(ORIGIN, "POST", "content-type,content-type"),
        )) {
            preflight(origin, method, headers)
                .expectStatus().isForbidden
                .expectHeader().doesNotExist(HttpHeaders.ACCESS_CONTROL_ALLOW_ORIGIN)
        }
        client.options().uri(SERENDIPITY_PATH).header(HttpHeaders.ORIGIN, ORIGIN)
            .exchange().expectStatus().isForbidden
        client.method(HttpMethod.OPTIONS).uri(SERENDIPITY_PATH).header(HttpHeaders.ORIGIN, ORIGIN)
            .header(HttpHeaders.ACCESS_CONTROL_REQUEST_METHOD, "POST")
            .header(HttpHeaders.ACCESS_CONTROL_REQUEST_HEADERS, "content-type")
            .bodyValue("unexpected body").exchange().expectStatus().isForbidden
        assertThat(captured.get()).isNull()
    }

    @Test
    fun `only the exact host path and post reach the generator`() {
        for (method in listOf(HttpMethod.GET, HttpMethod.HEAD, HttpMethod.PUT, HttpMethod.DELETE)) {
            client.method(method).uri(SERENDIPITY_PATH).header(HttpHeaders.ORIGIN, ORIGIN)
                .exchange().expectStatus().isEqualTo(405)
        }
        for (path in listOf("$SERENDIPITY_PATH/", "$SERENDIPITY_PATH/subpath", "/api/devhub/lab/other")) {
            client.post().uri(path).header(HttpHeaders.ORIGIN, ORIGIN)
                .contentType(MediaType.APPLICATION_JSON).bodyValue(BODY).exchange().expectStatus().is4xxClientError
        }
        client.post().uri(URI.create("http://127.0.0.1:$port/api/devhub/lab/serendipity/idea%73"))
            .header(HttpHeaders.ORIGIN, ORIGIN).contentType(MediaType.APPLICATION_JSON).bodyValue(BODY)
            .exchange().expectStatus().is4xxClientError
        for (host in listOf("other.youngwon.me", "127.0.0.1:$port")) {
            post().headers {
                it.set(HttpHeaders.HOST, host)
                it.set("X-Forwarded-Host", "devhub-api.youngwon.me")
            }
                .bodyValue(BODY).exchange().expectStatus().isNotFound
        }
        post("$SERENDIPITY_PATH?token=synthetic").bodyValue(BODY)
            .exchange().expectStatus().isBadRequest
        assertThat(captured.get()).isNull()
    }

    @Test
    fun `post requires a single allowed origin`() {
        for (origins in listOf(emptyList(), listOf("null"), listOf("https://other.youngwon.me"), listOf(ORIGIN, ORIGIN))) {
            client.post().uri(SERENDIPITY_PATH)
                .headers { if (origins.isNotEmpty()) it.addAll(HttpHeaders.ORIGIN, origins) }
                .contentType(MediaType.APPLICATION_JSON).bodyValue(BODY)
                .exchange().expectStatus().isForbidden
                .expectHeader().doesNotExist(HttpHeaders.ACCESS_CONTROL_ALLOW_ORIGIN)
        }
        assertThat(captured.get()).isNull()
    }

    @Test
    fun `wrong media types encodings and bodies over 1024 bytes never reach DevHub`() {
        for (type in listOf("text/plain", "application/problem+json", "application/json; charset=ISO-8859-1")) {
            post().headers { it.set(HttpHeaders.CONTENT_TYPE, type) }.bodyValue(BODY)
                .exchange().expectStatus().isBadRequest
                .expectHeader().valueEquals(HttpHeaders.ACCESS_CONTROL_ALLOW_ORIGIN, ORIGIN)
        }
        post().headers { it.remove(HttpHeaders.CONTENT_TYPE) }.exchange().expectStatus().isBadRequest
        post().header(HttpHeaders.CONTENT_ENCODING, "gzip").bodyValue(BODY).exchange().expectStatus().isBadRequest
        post().bodyValue("X".repeat(1_025)).exchange().expectStatus().isBadRequest
        post().body(Flux.just("가".repeat(200), "나".repeat(200)), String::class.java)
            .exchange().expectStatus().isBadRequest
        post().contentType(MediaType.APPLICATION_JSON).exchange().expectStatus().isBadRequest
        assertThat(captured.get()).isNull()

        post().bodyValue(BODY.padEnd(1_024 - (BODY.toByteArray().size - BODY.length)))
            .exchange().expectStatus().isOk
        assertThat(captured.get()?.body?.toByteArray()).hasSize(1_024)
    }

    @Test
    fun `a client that stalls in the request body is cut off at Gateway`() {
        post().body(Flux.concat(Mono.just("{"), Mono.never()), String::class.java)
            .exchange().expectStatus().isBadRequest
        assertThat(captured.get()).isNull()
    }

    @Test
    fun `success keeps the path and isolates the upstream identity and response`() {
        post().header(SERENDIPITY_CLIENT_HEADER, "0".repeat(64), "1".repeat(64))
            .header(HttpHeaders.AUTHORIZATION, "Bearer client-secret")
            .header(HttpHeaders.COOKIE, "session=client-secret")
            .header("X-User-Id", "client-secret")
            .header("X-Devhub-Mcp-Subject", "client-secret")
            .header("Forwarded", "for=203.0.113.4")
            .header("X-Forwarded-For", "203.0.113.4")
            .header("CF-Connecting-IP", "203.0.113.4")
            .header("X-Unneeded", "client-secret")
            .bodyValue(BODY).exchange()
            .expectStatus().isOk
            .expectHeader().contentType(MediaType.APPLICATION_JSON)
            .expectHeader().valueEquals(HttpHeaders.ACCESS_CONTROL_ALLOW_ORIGIN, ORIGIN)
            .expectHeader().valueEquals(HttpHeaders.CACHE_CONTROL, "no-store")
            .expectHeader().doesNotExist(HttpHeaders.ACCESS_CONTROL_ALLOW_CREDENTIALS)
            .expectHeader().doesNotExist(HttpHeaders.SET_COOKIE)
            .expectHeader().doesNotExist(HttpHeaders.LOCATION)
            .expectHeader().doesNotExist(SERENDIPITY_CLIENT_HEADER)
            .expectBody().json(PUBLIC_REPLY, org.springframework.test.json.JsonCompareMode.STRICT)

        val sent = requireNotNull(captured.get())
        assertThat(sent.path).isEqualTo(SERENDIPITY_PATH)
        assertThat(sent.method).isEqualTo("POST")
        assertThat(sent.body).isEqualTo(BODY)
        assertThat(sent.headers.getFirst(HttpHeaders.CONTENT_TYPE)).isEqualTo("application/json")
        assertThat(sent.headers.headerNames().map(String::lowercase)).doesNotContain(
            "authorization", "cookie", "origin", "x-user-id", "x-devhub-mcp-subject",
            "forwarded", "x-forwarded-for", "cf-connecting-ip", "x-unneeded",
        )
        val id = requireNotNull(sent.headers[SERENDIPITY_CLIENT_HEADER]).single()
        assertThat(id).matches("[0-9a-f]{64}").isNotIn("0".repeat(64), "1".repeat(64))

        post().header("X-Forwarded-For", "198.51.100.10").bodyValue(BODY)
            .exchange().expectStatus().isOk
        assertThat(captured.get()?.headers?.get(SERENDIPITY_CLIENT_HEADER)).containsExactly(id)

        client.get().uri("/healthz").header(SERENDIPITY_CLIENT_HEADER, "0".repeat(64))
            .exchange().expectStatus().isOk
        assertThat(captured.get()?.headers?.containsHeader(SERENDIPITY_CLIENT_HEADER)).isFalse()
    }

    @Test
    fun `public error statuses are preserved and upstream failures are sanitized`() {
        for ((reply, expected, retryAfter) in listOf(
            Triple(Reply(400, body = PRIVATE_ERROR), 400, null),
            Triple(Reply(429, "12", PRIVATE_ERROR), 429, "12"),
            Triple(Reply(429, "61", PRIVATE_ERROR), 429, null),
            Triple(Reply(429, "http://127.0.0.1:9999", PRIVATE_ERROR), 429, null),
            Triple(Reply(503, "12", PRIVATE_ERROR), 503, null),
            Triple(Reply(401, body = PRIVATE_ERROR), 503, null),
            Triple(Reply(302, body = PRIVATE_ERROR), 503, null),
            Triple(Reply(500, body = PRIVATE_ERROR), 503, null),
            Triple(Reply(200, body = PRIVATE_ERROR), 503, null),
            Triple(Reply(200, body = PUBLIC_REPLY + PUBLIC_REPLY), 503, null),
            Triple(Reply(200, body = "X".repeat(8_193)), 503, null),
        )) {
            upstreamReply.set(reply)
            val received = post().bodyValue(BODY).exchange()
                .expectStatus().isEqualTo(expected)
                .expectHeader().valueEquals(HttpHeaders.ACCESS_CONTROL_ALLOW_ORIGIN, ORIGIN)
                .expectHeader().valueEquals(HttpHeaders.ACCESS_CONTROL_EXPOSE_HEADERS, HttpHeaders.RETRY_AFTER)
                .expectHeader().doesNotExist(HttpHeaders.SET_COOKIE)
                .expectHeader().doesNotExist(HttpHeaders.LOCATION)
            if (retryAfter == null) received.expectHeader().doesNotExist(HttpHeaders.RETRY_AFTER)
            else received.expectHeader().valueEquals(HttpHeaders.RETRY_AFTER, retryAfter)
            received.expectBody().isEmpty
        }
    }

    @Test
    fun `upstream deadline covers a stall after successful response headers`() {
        upstreamReply.set(Reply(200, stall = true))
        post().bodyValue(BODY).exchange()
            .expectStatus().isEqualTo(503)
            .expectHeader().valueEquals(HttpHeaders.ACCESS_CONTROL_ALLOW_ORIGIN, ORIGIN)
            .expectBody().isEmpty
        assertThat(captured.get()?.path).isEqualTo(SERENDIPITY_PATH)
    }

    private fun preflight(origin: String, method: String, requestedHeaders: String) =
        client.options().uri(SERENDIPITY_PATH).header(HttpHeaders.ORIGIN, origin)
            .header(HttpHeaders.ACCESS_CONTROL_REQUEST_METHOD, method)
            .header(HttpHeaders.ACCESS_CONTROL_REQUEST_HEADERS, requestedHeaders)
            .exchange()

    private fun post(path: String = SERENDIPITY_PATH) = client.post().uri(path)
        .header(HttpHeaders.ORIGIN, ORIGIN).contentType(MediaType.APPLICATION_JSON)

    private data class Request(val path: String, val method: String, val headers: HttpHeaders, val body: String)
    private data class Reply(
        val status: Int,
        val retryAfter: String? = null,
        val body: String = UPSTREAM_REPLY,
        val stall: Boolean = false,
    )

    companion object {
        private const val ORIGIN = "https://devhub.youngwon.me"
        private const val BODY = """{"keywords":["부동산","철새","오픈월드"]}"""
        private const val PUBLIC_REPLY = """{"title":"철새의 도시","description":"새로운 탐험","model":"Qwen"}"""
        private const val UPSTREAM_REPLY =
            """{"title":"철새의 도시","description":"새로운 탐험","model":"Qwen","upstream":"http://127.0.0.1:9999"}"""
        private const val PRIVATE_ERROR = """{"message":"upstream credentials at http://127.0.0.1:9999"}"""
        private val captured = AtomicReference<Request>()
        private val upstreamReply = AtomicReference(Reply(200))
        private val upstream = HttpServer.create().host("127.0.0.1").port(0).handle { request, response ->
            request.receive().aggregate().asString().defaultIfEmpty("").flatMap { body ->
                val headers = HttpHeaders()
                for ((name, value) in request.requestHeaders().iteratorAsString()) headers.add(name, value)
                captured.set(Request(request.uri(), request.method().name(), headers, body))
                val reply = upstreamReply.get()
                response.status(reply.status)
                    .header(HttpHeaders.CONTENT_TYPE, "application/json")
                    .header(HttpHeaders.ACCESS_CONTROL_ALLOW_ORIGIN, "https://other.youngwon.me")
                    .header(HttpHeaders.ACCESS_CONTROL_ALLOW_CREDENTIALS, "true")
                    .header(HttpHeaders.SET_COOKIE, "upstream=secret")
                    .header(HttpHeaders.LOCATION, "http://127.0.0.1:9999")
                    .header(SERENDIPITY_CLIENT_HEADER, "upstream-secret")
                reply.retryAfter?.let { response.header(HttpHeaders.RETRY_AFTER, it) }
                if (reply.stall) response.sendString(Flux.concat(Mono.just("{"), Mono.never())).then()
                else response.sendString(Mono.just(reply.body)).then()
            }
        }.bindNow()

        @JvmStatic
        @DynamicPropertySource
        fun configure(registry: DynamicPropertyRegistry) {
            registry.add("gateway.devhub.base-url") { "http://127.0.0.1:${upstream.port()}" }
            registry.add("gateway.devhub.serendipity-client-key") { "12".repeat(32) }
        }

        @JvmStatic
        @AfterAll
        fun stopFixture() = upstream.disposeNow()
    }
}

@SpringBootTest(
    webEnvironment = SpringBootTest.WebEnvironment.RANDOM_PORT,
    properties = ["gateway.devhub.base-url=http://127.0.0.1:1", "gateway.devhub.serendipity-client-key=$LOCAL_CLIENT_KEY"],
)
@ActiveProfiles("local")
class LocalSerendipityGatewayTests(@param:LocalServerPort private val port: Int) {
    @Test
    fun `local profile admits only the loopback host and browser origin`() {
        val client = WebTestClient.bindToServer().baseUrl("http://127.0.0.1:$port").build()
        fun preflight(host: String, origin: String) =
            client.options().uri(SERENDIPITY_PATH).header(HttpHeaders.HOST, host)
                .header(HttpHeaders.ORIGIN, origin)
                .header(HttpHeaders.ACCESS_CONTROL_REQUEST_METHOD, "POST")
                .header(HttpHeaders.ACCESS_CONTROL_REQUEST_HEADERS, "content-type")
                .exchange()

        preflight("127.0.0.1:$port", "http://localhost:5173").expectStatus().isOk
            .expectHeader().valueEquals(HttpHeaders.ACCESS_CONTROL_ALLOW_ORIGIN, "http://localhost:5173")
        preflight("127.0.0.1:$port", "https://devhub.youngwon.me").expectStatus().isForbidden
        preflight("devhub-api.youngwon.me:$port", "http://localhost:5173")
            .expectHeader().doesNotExist(HttpHeaders.ACCESS_CONTROL_ALLOW_ORIGIN)

        client.post().uri(SERENDIPITY_PATH).header(HttpHeaders.ORIGIN, "http://localhost:5173")
            .contentType(MediaType.APPLICATION_JSON).bodyValue("{}").exchange()
            .expectStatus().isEqualTo(503)
            .expectBody().isEmpty
    }
}

private const val LOCAL_CLIENT_KEY = "4242424242424242424242424242424242424242424242424242424242424242"
