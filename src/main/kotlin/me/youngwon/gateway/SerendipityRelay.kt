package me.youngwon.gateway

import io.netty.resolver.AddressResolverGroup
import java.net.InetSocketAddress
import java.net.URI
import java.nio.file.Path
import java.time.Duration
import org.springframework.http.HttpHeaders
import org.springframework.http.HttpMethod
import org.springframework.http.HttpStatus
import org.springframework.http.MediaType
import org.springframework.web.reactive.function.client.ClientResponse
import org.springframework.web.reactive.function.client.WebClient
import org.springframework.web.server.ServerWebExchange
import reactor.core.publisher.Mono

internal fun startSerendipityRelay(
    root: Path = SERENDIPITY_TLS_ROOT,
    port: Int = 18081,
    gatewayTarget: URI = URI.create("https://$GATEWAY_DNS:8443"),
    resolver: AddressResolverGroup<InetSocketAddress>? = null,
): SerendipityListener {
    val egress = SerendipityTls(root.resolve("egress"))
    val relay = SerendipityRelay(gatewayTarget, serendipityClient(egress.client(RELAY_DNS, GATEWAY_DNS), resolver = resolver))
    return bindSerendipity("127.0.0.1", port, handler = relay::handle)
}

private class SerendipityRelay(private val gateway: URI, private val client: WebClient) {
    fun handle(exchange: ServerWebExchange): Mono<Void> {
        val request = exchange.request
        val headers = exchange.response.headers
        headers.set(HttpHeaders.CACHE_CONTROL, "no-store")
        headers.vary = listOf(HttpHeaders.ORIGIN, HttpHeaders.ACCESS_CONTROL_REQUEST_METHOD, HttpHeaders.ACCESS_CONTROL_REQUEST_HEADERS)
        rejectTrustedRequest(exchange)?.let { return complete(exchange, it) }

        if (request.method == HttpMethod.OPTIONS) {
            if (!validSerendipityPreflight(exchange, SERENDIPITY_ORIGIN)) return complete(exchange, HttpStatus.FORBIDDEN)
            return forward(exchange, preflight = true, body = ByteArray(0))
        }
        headers.accessControlAllowOrigin = SERENDIPITY_ORIGIN
        headers.accessControlAllowCredentials = true
        headers.accessControlExposeHeaders = listOf(HttpHeaders.RETRY_AFTER)
        if (request.method != HttpMethod.POST) {
            headers.allow = setOf(HttpMethod.POST, HttpMethod.OPTIONS)
            return complete(exchange, HttpStatus.METHOD_NOT_ALLOWED)
        }
        if (!jsonRequest(exchange)) return complete(exchange, HttpStatus.BAD_REQUEST)
        return readPublicBody(exchange).flatMap { body ->
            if (body.isEmpty()) complete(exchange, HttpStatus.BAD_REQUEST)
            else forward(exchange, preflight = false, body = body)
        }
    }

    private fun forward(exchange: ServerWebExchange, preflight: Boolean, body: ByteArray): Mono<Void> {
        val spec = client.method(if (preflight) HttpMethod.OPTIONS else HttpMethod.POST)
            .uri(gateway.resolve(SERENDIPITY_PATH))
            .header(HttpHeaders.HOST, SERENDIPITY_PUBLIC_HOST)
            .header(HttpHeaders.ORIGIN, SERENDIPITY_ORIGIN)
        val request = if (preflight) spec.header(HttpHeaders.ACCESS_CONTROL_REQUEST_METHOD, "POST")
            .header(HttpHeaders.ACCESS_CONTROL_REQUEST_HEADERS, HttpHeaders.CONTENT_TYPE) else {
            val headers = exchange.request.headers
            headers.getFirst(VISITOR_IP)?.let { spec.header(VISITOR_IP, it) }
            val cookies = headers.getFirst(HttpHeaders.COOKIE).orEmpty().split(';').map(String::trim)
                .filter { it.substringBefore('=').trim() == SERENDIPITY_COOKIE }
            if (cookies.isNotEmpty()) spec.header(HttpHeaders.COOKIE, cookies.joinToString("; "))
            spec.contentType(MediaType.APPLICATION_JSON).contentLength(body.size.toLong()).bodyValue(body)
        }
        return request.exchangeToMono { upstream ->
            val status = HttpStatus.resolve(upstream.statusCode().value())
            val safeStatus = status?.takeIf { it in RESPONSE_STATUSES } ?: HttpStatus.SERVICE_UNAVAILABLE
            if (!preflight && status == safeStatus && status in BODY_STATUSES &&
                upstream.headers().contentType().orElse(null)?.toString()?.let(::serendipityJson) == true
            ) {
                upstream.bodyToMono(ByteArray::class.java)
                    .map { RelayReply(safeStatus, upstream, it) }
                    .defaultIfEmpty(RelayReply(safeStatus, upstream))
            } else Mono.just(RelayReply(safeStatus, upstream))
        }.timeout(Duration.ofSeconds(30)).onErrorReturn(RelayReply(HttpStatus.SERVICE_UNAVAILABLE))
            .flatMap { reply -> respond(exchange, preflight, reply) }
    }

    private fun respond(exchange: ServerWebExchange, preflight: Boolean, reply: RelayReply): Mono<Void> {
        val response = exchange.response
        val headers = response.headers
        val source = reply.upstream?.headers()
        if (preflight && reply.status == HttpStatus.OK) {
            headers.accessControlAllowOrigin = SERENDIPITY_ORIGIN
            headers.accessControlAllowCredentials = true
            headers.accessControlAllowMethods = listOf(HttpMethod.POST)
            headers.accessControlAllowHeaders = listOf(HttpHeaders.CONTENT_TYPE)
        }
        if (!preflight) {
            source?.header(HttpHeaders.SET_COOKIE)?.singleOrNull()
                ?.takeIf { it.startsWith("$SERENDIPITY_COOKIE=") }
                ?.let { headers.set(HttpHeaders.SET_COOKIE, it) }
            if (reply.status == HttpStatus.TOO_MANY_REQUESTS) {
                source?.header(HttpHeaders.RETRY_AFTER)?.singleOrNull()
                    ?.takeIf { RETRY_AFTER_SECONDS.matches(it) && it.toInt() <= RETRY_AFTER_LIMIT }
                    ?.let { headers.set(HttpHeaders.RETRY_AFTER, it) }
            }
        }
        val body = reply.body ?: return complete(exchange, reply.status)
        response.statusCode = reply.status
        headers.contentType = MediaType.APPLICATION_JSON
        headers.contentLength = body.size.toLong()
        return response.writeWith(Mono.just(response.bufferFactory().wrap(body)))
    }

    private fun complete(exchange: ServerWebExchange, status: HttpStatus): Mono<Void> {
        exchange.response.statusCode = status
        return exchange.response.setComplete()
    }

    private data class RelayReply(val status: HttpStatus, val upstream: ClientResponse? = null, val body: ByteArray? = null)

    private companion object {
        val RESPONSE_STATUSES = setOf(HttpStatus.OK, HttpStatus.BAD_REQUEST, HttpStatus.UNAUTHORIZED,
            HttpStatus.FORBIDDEN, HttpStatus.NOT_FOUND, HttpStatus.METHOD_NOT_ALLOWED,
            HttpStatus.PRECONDITION_REQUIRED, HttpStatus.TOO_MANY_REQUESTS, HttpStatus.SERVICE_UNAVAILABLE)
        val BODY_STATUSES = setOf(HttpStatus.OK, HttpStatus.SERVICE_UNAVAILABLE)
    }
}
