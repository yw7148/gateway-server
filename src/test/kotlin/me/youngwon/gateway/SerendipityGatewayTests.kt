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
import org.springframework.test.web.reactive.server.WebTestClient
import reactor.core.publisher.Flux
import reactor.core.publisher.Mono
import reactor.netty.http.server.HttpServer

class SerendipityGatewayTests {
    private val port = listener.port
    private val client = WebTestClient.bindToServer()
        .baseUrl("http://127.0.0.1:$port")
        .defaultHeader(HttpHeaders.HOST, SERENDIPITY_PUBLIC_HOST)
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
            .expectHeader().valueEquals(HttpHeaders.ACCESS_CONTROL_ALLOW_CREDENTIALS, "true")
            .expectHeader().doesNotExist(HttpHeaders.SET_COOKIE)
            .expectBody().isEmpty

        for ((origin, method, headers) in listOf(
            Triple("https://other.youngwon.me", "POST", "content-type"),
            Triple("http://localhost:5173", "POST", "content-type"),
            Triple(ORIGIN, "PUT", "content-type"),
            Triple(ORIGIN, "POST", "content-type,authorization"),
            Triple(ORIGIN, "POST", "content-type,$SERENDIPITY_CLIENT_HEADER"),
            Triple(ORIGIN, "POST", "content-type,$SERENDIPITY_IP_HEADER"),
            Triple(ORIGIN, "POST", "content-type,content-type"),
        )) {
            preflight(origin, method, headers)
                .expectStatus().isForbidden
                .expectHeader().doesNotExist(HttpHeaders.ACCESS_CONTROL_ALLOW_ORIGIN)
                .expectHeader().doesNotExist(HttpHeaders.ACCESS_CONTROL_ALLOW_CREDENTIALS)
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
        val cookie = issueBrowserCookie()
        post().header(SERENDIPITY_CLIENT_HEADER, "0".repeat(64))
            .header(SERENDIPITY_IP_HEADER, "2".repeat(64))
            .header(HttpHeaders.AUTHORIZATION, "Bearer client-secret")
            .header(HttpHeaders.COOKIE, "$cookie; session=client-secret")
            .header("X-User-Id", "client-secret")
            .header("X-Devhub-Mcp-Subject", "client-secret")
            .header("Forwarded", "for=203.0.113.4")
            .header("X-Forwarded-For", "203.0.113.4")
            .header("CF-Connecting-IP", "8.8.4.4")
            .header("X-Unneeded", "client-secret")
            .bodyValue(BODY).exchange()
            .expectStatus().isOk
            .expectHeader().contentType(MediaType.APPLICATION_JSON)
            .expectHeader().valueEquals(HttpHeaders.ACCESS_CONTROL_ALLOW_ORIGIN, ORIGIN)
            .expectHeader().valueEquals(HttpHeaders.CACHE_CONTROL, "no-store")
            .expectHeader().valueEquals(HttpHeaders.ACCESS_CONTROL_ALLOW_CREDENTIALS, "true")
            .expectHeader().doesNotExist(HttpHeaders.SET_COOKIE)
            .expectHeader().doesNotExist(HttpHeaders.LOCATION)
            .expectHeader().doesNotExist(SERENDIPITY_CLIENT_HEADER)
            .expectHeader().doesNotExist(SERENDIPITY_IP_HEADER)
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
        val ip = requireNotNull(sent.headers[SERENDIPITY_IP_HEADER]).single()
        assertThat(ip).matches("[0-9a-f]{64}").isNotIn("2".repeat(64), id)

        post().header(HttpHeaders.COOKIE, cookie).header("X-Forwarded-For", "198.51.100.10").bodyValue(BODY)
            .exchange().expectStatus().isOk
        assertThat(captured.get()?.headers?.get(SERENDIPITY_CLIENT_HEADER)).containsExactly(id)
        assertThat(captured.get()?.headers?.containsHeader(SERENDIPITY_IP_HEADER)).isFalse()

        captured.set(null)
        client.get().uri("/healthz").header(SERENDIPITY_CLIENT_HEADER, "0".repeat(64))
            .exchange().expectStatus().isNotFound
        assertThat(captured.get()).isNull()
    }

    @Test
    fun `unverified cookies permit a cached response but are never sent as browser IDs`() {
        val cookie = issueBrowserCookie()
        assertThat(captured.get()?.headers?.containsHeader(SERENDIPITY_CLIENT_HEADER)).isFalse()

        upstreamReply.set(Reply(428, body = PRIVATE_ERROR))
        val tampered = cookie.dropLast(1) + if (cookie.last() == '0') '1' else '0'
        val refreshed = listOf(tampered, "$cookie; $cookie", "unrelated=fixture").map { header ->
            val result = post().header(HttpHeaders.COOKIE, header)
                .header(SERENDIPITY_CLIENT_HEADER, "1".repeat(64)).bodyValue(BODY).exchange()
                .expectStatus().isEqualTo(428).expectBody().isEmpty
            assertThat(captured.get()?.headers?.containsHeader(SERENDIPITY_CLIENT_HEADER)).isFalse()
            assertThat(captured.get()?.headers?.containsHeader(HttpHeaders.COOKIE)).isFalse()
            requireNotNull(result.responseHeaders.getFirst(HttpHeaders.SET_COOKIE)).substringBefore(';')
        }
        assertThat(refreshed).doesNotHaveDuplicates().doesNotContain(cookie, tampered)
    }

    @Test
    fun `changing browser or IP preserves the independent identity on the other axis`() {
        val first = issueBrowserCookie()
        val second = issueBrowserCookie()
        fun send(cookie: String, ip: String): Pair<String?, String?> {
            post().header(HttpHeaders.COOKIE, cookie).header("CF-Connecting-IP", ip)
                .bodyValue(BODY).exchange().expectStatus().isOk
            val sent = requireNotNull(captured.get()).headers
            return sent.getFirst(SERENDIPITY_CLIENT_HEADER) to sent.getFirst(SERENDIPITY_IP_HEADER)
        }
        val firstPair = send(first, "8.8.4.4")
        val secondPair = send(second, "8.8.4.4")
        val movedFirst = send(first, "8.8.8.8")
        assertThat(firstPair.first).isNotNull().isNotEqualTo(secondPair.first).isEqualTo(movedFirst.first)
        assertThat(firstPair.second).isNotNull().isEqualTo(secondPair.second).isNotEqualTo(movedFirst.second)
    }

    @Test
    fun `public error statuses are preserved and upstream failures are sanitized`() {
        val cookie = issueBrowserCookie()
        for ((reply, expected, retryAfter) in listOf(
            Triple(Reply(400, body = PRIVATE_ERROR), 400, null),
            Triple(Reply(428, body = PRIVATE_ERROR), 428, null),
            Triple(Reply(429, "12", PRIVATE_ERROR), 429, "12"),
            Triple(Reply(429, "61", PRIVATE_ERROR), 429, "61"),
            Triple(Reply(429, "2678400", PRIVATE_ERROR), 429, "2678400"),
            Triple(Reply(429, "2678401", PRIVATE_ERROR), 429, null),
            Triple(Reply(429, "0001", PRIVATE_ERROR), 429, null),
            Triple(Reply(429, "http://127.0.0.1:9999", PRIVATE_ERROR), 429, null),
            Triple(Reply(503, "12", PRIVATE_ERROR), 503, null),
            Triple(Reply(503, body = """{"code":"serendipity_disabled","code":"other"}"""), 503, null),
            Triple(Reply(503, body = """{"error":{"code":"serendipity_disabled"}}"""), 503, null),
            Triple(Reply(503, body = """{"code":"serendipity_disabled"}""", contentType = "text/plain"), 503, null),
            Triple(Reply(401, body = PRIVATE_ERROR), 503, null),
            Triple(Reply(302, body = PRIVATE_ERROR), 503, null),
            Triple(Reply(500, body = PRIVATE_ERROR), 503, null),
            Triple(Reply(200, body = PRIVATE_ERROR), 503, null),
            Triple(Reply(200, body = PUBLIC_REPLY + PUBLIC_REPLY), 503, null),
            Triple(Reply(200, body = "X".repeat(8_193)), 503, null),
        )) {
            upstreamReply.set(reply)
            val received = post().header(HttpHeaders.COOKIE, cookie).bodyValue(BODY).exchange()
                .expectStatus().isEqualTo(expected)
                .expectHeader().valueEquals(HttpHeaders.ACCESS_CONTROL_ALLOW_ORIGIN, ORIGIN)
                .expectHeader().valueEquals(HttpHeaders.ACCESS_CONTROL_ALLOW_CREDENTIALS, "true")
                .expectHeader().valueEquals(HttpHeaders.ACCESS_CONTROL_EXPOSE_HEADERS, HttpHeaders.RETRY_AFTER)
                .expectHeader().doesNotExist(HttpHeaders.SET_COOKIE)
                .expectHeader().doesNotExist(HttpHeaders.LOCATION)
            if (retryAfter == null) received.expectHeader().doesNotExist(HttpHeaders.RETRY_AFTER)
            else received.expectHeader().valueEquals(HttpHeaders.RETRY_AFTER, retryAfter)
            received.expectBody().isEmpty
        }
    }

    @Test
    fun `disabled model exposes only the fixed public code after upstream validation`() {
        val cookie = issueBrowserCookie()
        upstreamReply.set(Reply(503, "12", """{"code":"serendipity_disabled","message":"private detail"}"""))

        post().header(HttpHeaders.COOKIE, cookie).header("CF-Connecting-IP", "8.8.4.4")
            .bodyValue(BODY).exchange().expectStatus().isEqualTo(503)
            .expectHeader().contentType(MediaType.APPLICATION_JSON)
            .expectHeader().valueEquals(HttpHeaders.ACCESS_CONTROL_ALLOW_ORIGIN, ORIGIN)
            .expectHeader().valueEquals(HttpHeaders.ACCESS_CONTROL_ALLOW_CREDENTIALS, "true")
            .expectHeader().valueEquals(HttpHeaders.CACHE_CONTROL, "no-store")
            .expectHeader().doesNotExist(HttpHeaders.RETRY_AFTER)
            .expectHeader().doesNotExist(HttpHeaders.SET_COOKIE)
            .expectHeader().doesNotExist(HttpHeaders.LOCATION)
            .expectBody().json("""{"code":"serendipity_disabled"}""", org.springframework.test.json.JsonCompareMode.STRICT)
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

    private fun issueBrowserCookie(): String {
        val result = post().bodyValue(BODY).exchange()
            .expectStatus().isOk
            .expectBody().returnResult()
        val cookie = requireNotNull(result.responseHeaders[HttpHeaders.SET_COOKIE]).single()
        assertThat(cookie.substringBefore('=')).isEqualTo("__Secure-devhub-serendipity")
        val attributes = cookie.split(';').drop(1).map { it.trim().lowercase() }
        assertThat(attributes).contains("path=/api/devhub/lab/serendipity/", "max-age=2592000", "httponly", "secure", "samesite=strict")
        assertThat(attributes.none { it.startsWith("domain=") }).isTrue()
        return cookie.substringBefore(';')
    }

    private data class Request(val path: String, val method: String, val headers: HttpHeaders, val body: String)
    private data class Reply(
        val status: Int,
        val retryAfter: String? = null,
        val body: String = UPSTREAM_REPLY,
        val stall: Boolean = false,
        val contentType: String = MediaType.APPLICATION_JSON_VALUE,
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
                    .header(HttpHeaders.CONTENT_TYPE, reply.contentType)
                    .header(HttpHeaders.ACCESS_CONTROL_ALLOW_ORIGIN, "https://other.youngwon.me")
                    .header(HttpHeaders.ACCESS_CONTROL_ALLOW_CREDENTIALS, "true")
                    .header(HttpHeaders.SET_COOKIE, "upstream=secret")
                    .header(HttpHeaders.LOCATION, "http://127.0.0.1:9999")
                    .header(SERENDIPITY_CLIENT_HEADER, "upstream-secret")
                    .header(SERENDIPITY_IP_HEADER, "upstream-secret")
                reply.retryAfter?.let { response.header(HttpHeaders.RETRY_AFTER, it) }
                if (reply.stall) response.sendString(Flux.concat(Mono.just("{"), Mono.never())).then()
                else response.sendString(Mono.just(reply.body)).then()
            }
        }.bindNow()

        private val handler = SerendipityHandler(SERENDIPITY_PUBLIC_HOST, ORIGIN, false,
            SerendipityIdentity("12".repeat(32), false),
            URI.create("http://127.0.0.1:${upstream.port()}"), serendipityClient())
        private val listener = bindSerendipity("127.0.0.1", 0, handler = handler::handle)

        @JvmStatic
        @AfterAll
        fun stopFixture() {
            listener.close()
            upstream.disposeNow()
        }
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

        preflight("localhost:$port", "http://localhost:5173").expectStatus().isOk
            .expectHeader().valueEquals(HttpHeaders.ACCESS_CONTROL_ALLOW_ORIGIN, "http://localhost:5173")
        preflight("localhost:$port", "https://devhub.youngwon.me").expectStatus().isForbidden
        for (host in listOf("127.0.0.1:$port", "devhub-api.youngwon.me:$port")) {
            preflight(host, "http://localhost:5173").expectHeader().doesNotExist(HttpHeaders.ACCESS_CONTROL_ALLOW_ORIGIN)
        }

        val response = client.post().uri(SERENDIPITY_PATH).header(HttpHeaders.HOST, "localhost:$port")
            .header(HttpHeaders.ORIGIN, "http://localhost:5173")
            .contentType(MediaType.APPLICATION_JSON).bodyValue("{}").exchange()
            .expectStatus().isEqualTo(503)
            .expectBody().isEmpty
        val cookie = requireNotNull(response.responseHeaders[HttpHeaders.SET_COOKIE]).single()
        assertThat(cookie.substringBefore('=')).isEqualTo("devhub-serendipity-local")
        val attributes = cookie.split(';').drop(1).map { it.trim().lowercase() }
        assertThat(attributes).contains("httponly", "samesite=strict").doesNotContain("secure")
    }
}

private const val LOCAL_CLIENT_KEY = "4242424242424242424242424242424242424242424242424242424242424242"

@SpringBootTest(
    webEnvironment = SpringBootTest.WebEnvironment.RANDOM_PORT,
    properties = [
        "gateway.devhub.base-url=http://127.0.0.1:1",
        "gateway.devhub.serendipity-client-key=$LOCAL_CLIENT_KEY",
        "gateway.devhub.serendipity-trusted-proxy-ips=127.0.0.1",
    ],
)
class OrdinarySerendipityPortTests(@param:LocalServerPort private val port: Int) {
    @Test
    fun `signing key and legacy peer settings cannot enable the ordinary port`() {
        val client = WebTestClient.bindToServer().baseUrl("http://127.0.0.1:$port").build()
        client.post().uri(SERENDIPITY_PATH).header(HttpHeaders.HOST, SERENDIPITY_PUBLIC_HOST)
            .header(HttpHeaders.ORIGIN, SERENDIPITY_ORIGIN).header(VISITOR_IP, "8.8.4.4")
            .contentType(MediaType.APPLICATION_JSON).bodyValue("{}").exchange()
            .expectStatus().isUnauthorized
            .expectHeader().doesNotExist(HttpHeaders.SET_COOKIE)
        client.options().uri(SERENDIPITY_PATH).header(HttpHeaders.HOST, SERENDIPITY_PUBLIC_HOST)
            .header(HttpHeaders.ORIGIN, SERENDIPITY_ORIGIN)
            .header(HttpHeaders.ACCESS_CONTROL_REQUEST_METHOD, "POST")
            .header(HttpHeaders.ACCESS_CONTROL_REQUEST_HEADERS, "content-type").exchange()
            .expectStatus().isUnauthorized
        client.post().uri(SERENDIPITY_PATH).header(HttpHeaders.HOST, "portfolio-api.youngwon.me")
            .contentType(MediaType.APPLICATION_JSON).bodyValue("{}").exchange()
            .expectStatus().isNotFound
    }
}
