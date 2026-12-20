package me.youngwon.gateway

import io.netty.handler.codec.http.HttpHeaderNames
import java.net.InetSocketAddress
import java.net.URI
import java.time.Duration
import org.springframework.http.HttpHeaders
import org.springframework.http.HttpMethod
import org.springframework.http.HttpStatus
import org.springframework.http.MediaType
import org.springframework.web.reactive.function.client.WebClient
import org.springframework.web.server.ServerWebExchange
import reactor.core.publisher.Mono
import tools.jackson.databind.DeserializationFeature
import tools.jackson.databind.json.JsonMapper

internal class SerendipityHandler(
    private val host: String,
    private val origin: String,
    private val local: Boolean,
    private val identity: SerendipityIdentity,
    private val upstream: URI,
    private val client: WebClient,
    private val webAuthority: String? = null,
) {
    private val json = JsonMapper.builder()
        .enable(DeserializationFeature.FAIL_ON_TRAILING_TOKENS, DeserializationFeature.FAIL_ON_READING_DUP_TREE_KEY)
        .build()

    fun matches(exchange: ServerWebExchange): Boolean {
        if (exchange.request.uri.rawPath != SERENDIPITY_PATH) return false

        val request = nativeRequest(exchange)
        val authority = request.requestHeaders().getAll(HttpHeaderNames.HOST).singleOrNull() ?: return false
        if (!local) return authority.equals(host, ignoreCase = true) && request.uri().substringBefore('?') == SERENDIPITY_PATH
        val port = authority.substringAfter(':', "")
        return request.uri().substringBefore('?') == SERENDIPITY_PATH &&
            authority.substringBefore(':').equals(host, ignoreCase = true) &&
            (':' !in authority || (port.all { it in '0'..'9' } && port.toIntOrNull() in 1..65_535))
    }

    fun handle(exchange: ServerWebExchange): Mono<Void> {
        setCacheHeaders(exchange.response.headers)
        if (!matches(exchange)) return complete(exchange, HttpStatus.NOT_FOUND)
        if (!local) rejectTrustedRequest(exchange)?.let { return complete(exchange, it) }
        return if (exchange.request.method == HttpMethod.OPTIONS) preflight(exchange) else generate(exchange)
    }

    private fun generate(exchange: ServerWebExchange): Mono<Void> {
        val headers = exchange.request.headers
        val response = exchange.response.headers
        if (headers[HttpHeaders.ORIGIN] != listOf(origin)) return complete(exchange, HttpStatus.FORBIDDEN)

        response.accessControlAllowOrigin = origin
        response.accessControlAllowCredentials = true
        response.accessControlExposeHeaders = listOf(HttpHeaders.RETRY_AFTER)
        if (exchange.request.method != HttpMethod.POST) {
            response.allow = setOf(HttpMethod.POST, HttpMethod.OPTIONS)
            return complete(exchange, HttpStatus.METHOD_NOT_ALLOWED)
        }
        if (nativeRequest(exchange).uri() != SERENDIPITY_PATH || !jsonRequest(exchange)) {
            return complete(exchange, HttpStatus.BAD_REQUEST)
        }
        return readPublicBody(exchange)
            .flatMap { body ->
                if (body.isEmpty()) return@flatMap complete(exchange, HttpStatus.BAD_REQUEST)
                val browserId = identity.browserId(headers[HttpHeaders.COOKIE].orEmpty())
                if (browserId == null) exchange.response.addCookie(identity.issueCookie())
                val ipId = if (local) {
                    identity.localIpId((nativeRequest(exchange).connectionRemoteAddress() as? InetSocketAddress)?.address)
                } else identity.authenticatedIpId(headers.getFirst(VISITOR_IP)?.let(::visitorAddress))
                forward(browserId, ipId, body).flatMap { respond(exchange, it) }
            }
    }

    fun preflight(exchange: ServerWebExchange): Mono<Void> {
        val response = exchange.response.headers
        setCacheHeaders(response)
        if (!validSerendipityPreflight(exchange, origin)) return complete(exchange, HttpStatus.FORBIDDEN)
        response.accessControlAllowOrigin = origin
        response.accessControlAllowCredentials = true
        response.accessControlAllowMethods = listOf(HttpMethod.POST)
        response.accessControlAllowHeaders = listOf(HttpHeaders.CONTENT_TYPE)
        return complete(exchange, HttpStatus.OK)
    }

    private fun forward(browserId: String?, ipId: String?, body: ByteArray): Mono<Result> =
        client.post().uri(upstream.resolve(SERENDIPITY_PATH))
            .contentType(MediaType.APPLICATION_JSON).contentLength(body.size.toLong())
            .headers { headers ->
                webAuthority?.let { headers.set(HttpHeaders.HOST, it) }
                browserId?.let { headers.set(SERENDIPITY_CLIENT_HEADER, it) }
                ipId?.let { headers.set(SERENDIPITY_IP_HEADER, it) }
            }
            .bodyValue(body)
            .exchangeToMono { upstream ->
                when (val status = upstream.statusCode()) {
                    HttpStatus.OK, HttpStatus.SERVICE_UNAVAILABLE -> {
                        if (upstream.headers().contentType().orElse(null)?.toString()?.let(::serendipityJson) != true) {
                            Mono.just(unavailable)
                        } else upstream.bodyToMono(ByteArray::class.java).map { bytes ->
                            if (status == HttpStatus.OK) success(bytes) else disabled(bytes)
                        }.defaultIfEmpty(unavailable)
                    }
                    HttpStatus.BAD_REQUEST -> Mono.just(Result(HttpStatus.BAD_REQUEST))
                    HttpStatus.PRECONDITION_REQUIRED -> Mono.just(Result(HttpStatus.PRECONDITION_REQUIRED))
                    HttpStatus.TOO_MANY_REQUESTS -> {
                        val retryAfter = upstream.headers().header(HttpHeaders.RETRY_AFTER).singleOrNull()
                            ?.takeIf { RETRY_AFTER_SECONDS.matches(it) && it.toInt() <= RETRY_AFTER_LIMIT }
                        Mono.just(Result(HttpStatus.TOO_MANY_REQUESTS, retryAfter))
                    }
                    else -> Mono.just(unavailable)
                }
            }
            .timeout(Duration.ofSeconds(25))
            .onErrorReturn(unavailable)

    private fun success(body: ByteArray): Result {
        val jsonBody = json.readTree(body)
        val fields = listOf("title", "description", "model").associateWith {
            jsonBody.path(it).stringValue()?.takeUnless(String::isBlank) ?: return unavailable
        }
        return Result(HttpStatus.OK, body = json.writeValueAsBytes(fields))
    }

    private fun disabled(body: ByteArray): Result =
        if (json.readTree(body).path("code").stringValue() == DISABLED_CODE) disabledResponse else unavailable

    private fun setCacheHeaders(headers: HttpHeaders) {
        headers.vary = listOf(
            HttpHeaders.ORIGIN, HttpHeaders.ACCESS_CONTROL_REQUEST_METHOD, HttpHeaders.ACCESS_CONTROL_REQUEST_HEADERS,
        )
        headers.set(HttpHeaders.CACHE_CONTROL, "no-store")
    }

    private fun respond(exchange: ServerWebExchange, result: Result): Mono<Void> {
        val response = exchange.response
        response.statusCode = result.status
        result.retryAfter?.let { response.headers.set(HttpHeaders.RETRY_AFTER, it) }
        val body = result.body ?: return response.setComplete()
        response.headers.contentType = MediaType.APPLICATION_JSON
        response.headers.contentLength = body.size.toLong()
        return response.writeWith(Mono.just(response.bufferFactory().wrap(body)))
    }

    private fun complete(exchange: ServerWebExchange, status: HttpStatus): Mono<Void> {
        exchange.response.statusCode = status
        return exchange.response.setComplete()
    }

    private data class Result(val status: HttpStatus, val retryAfter: String? = null, val body: ByteArray? = null)

    private companion object {
        const val DISABLED_CODE = "serendipity_disabled"
        val unavailable = Result(HttpStatus.SERVICE_UNAVAILABLE)
        val disabledResponse = Result(HttpStatus.SERVICE_UNAVAILABLE, body = """{"code":"$DISABLED_CODE"}""".toByteArray())
    }
}

internal const val SERENDIPITY_PATH = "/api/devhub/lab/serendipity/ideas"
internal const val SERENDIPITY_CLIENT_HEADER = "X-Devhub-Serendipity-Client"
internal const val SERENDIPITY_IP_HEADER = "X-Devhub-Serendipity-IP"
