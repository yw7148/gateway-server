package me.youngwon.gateway

import io.netty.channel.ChannelOption
import io.netty.channel.group.DefaultChannelGroup
import io.netty.handler.ssl.SslContext
import io.netty.handler.ssl.SslHandler
import io.netty.resolver.AddressResolverGroup
import java.net.InetSocketAddress
import io.netty.util.concurrent.GlobalEventExecutor
import java.net.URI
import java.nio.file.Path
import java.security.cert.X509Certificate
import java.time.Duration
import org.springframework.core.io.buffer.DataBufferLimitException
import org.springframework.core.io.buffer.DataBufferUtils
import org.springframework.http.HttpHeaders
import org.springframework.http.HttpMethod
import org.springframework.http.HttpStatus
import org.springframework.http.MediaType
import org.springframework.http.client.reactive.ReactorClientHttpConnector
import org.springframework.http.server.reactive.ReactorHttpHandlerAdapter
import org.springframework.http.server.reactive.ServerHttpRequestDecorator
import org.springframework.web.reactive.function.client.WebClient
import org.springframework.web.server.ServerWebExchange
import org.springframework.web.server.WebHandler
import org.springframework.web.server.adapter.HttpWebHandlerAdapter
import reactor.core.publisher.Mono
import reactor.netty.DisposableServer
import reactor.netty.http.HttpProtocol
import reactor.netty.http.client.HttpClient
import reactor.netty.http.server.HttpServer
import reactor.netty.http.server.HttpServerRequest

internal const val SERENDIPITY_PREFIX = "/api/devhub/lab/serendipity"
internal const val SERENDIPITY_PUBLIC_HOST = "devhub-api.youngwon.me"
internal const val SERENDIPITY_ORIGIN = "https://devhub.youngwon.me"
internal const val VISITOR_IP = "CF-Connecting-IP"
internal const val REQUEST_LIMIT = 1_024
internal const val RETRY_AFTER_LIMIT = 31 * 24 * 60 * 60
internal val RETRY_AFTER_SECONDS = Regex("[1-9][0-9]{0,6}")

internal enum class SerendipityRole { RELAY, GATEWAY }

internal fun serendipityRole(value: String?): SerendipityRole? = when (value) {
    null, "" -> null
    "relay" -> SerendipityRole.RELAY
    "gateway" -> SerendipityRole.GATEWAY
    else -> throw IllegalArgumentException("Invalid SERENDIPITY_MTLS_ROLE for the Gateway image.")
}

internal fun nativeRequest(exchange: ServerWebExchange): HttpServerRequest =
    ServerHttpRequestDecorator.getNativeRequest(exchange.request)

internal fun rejectTrustedRequest(exchange: ServerWebExchange): HttpStatus? {
    val request = nativeRequest(exchange)
    val headers = request.requestHeaders()
    return when {
        request.uri() != SERENDIPITY_PATH ->
            if (request.uri().substringBefore('?') == SERENDIPITY_PATH) HttpStatus.BAD_REQUEST else HttpStatus.NOT_FOUND
        !headers.getAll("Host").singleOrNull().equals(SERENDIPITY_PUBLIC_HOST, ignoreCase = true) -> HttpStatus.NOT_FOUND
        headers.names().any { headers.getAll(it).size != 1 } -> HttpStatus.FORBIDDEN
        headers.get("Origin") != SERENDIPITY_ORIGIN || headers.contains("CF-Worker") -> HttpStatus.FORBIDDEN
        headers.contains(VISITOR_IP) && visitorAddress(headers.get(VISITOR_IP)) == null -> HttpStatus.FORBIDDEN
        else -> null
    }
}

internal fun jsonRequest(exchange: ServerWebExchange): Boolean {
    val headers = exchange.request.headers
    return headers[HttpHeaders.CONTENT_TYPE]?.singleOrNull()?.let(::serendipityJson) == true &&
        !headers.containsHeader(HttpHeaders.CONTENT_ENCODING) && headers.contentLength <= REQUEST_LIMIT
}

internal fun serendipityJson(value: String): Boolean = runCatching {
    val type = MediaType.parseMediaType(value)
    type.equalsTypeAndSubtype(MediaType.APPLICATION_JSON) &&
        (type.parameters.isEmpty() || (type.parameters.size == 1 && type.charset == Charsets.UTF_8))
}.getOrDefault(false)

internal fun validSerendipityPreflight(exchange: ServerWebExchange, origin: String): Boolean {
    val headers = exchange.request.headers
    return headers[HttpHeaders.ORIGIN] == listOf(origin) && nativeRequest(exchange).uri() == SERENDIPITY_PATH &&
        headers[HttpHeaders.ACCESS_CONTROL_REQUEST_METHOD] == listOf("POST") &&
        headers[HttpHeaders.ACCESS_CONTROL_REQUEST_HEADERS]?.singleOrNull().equals(HttpHeaders.CONTENT_TYPE, true) &&
        !headers.containsHeader("Access-Control-Request-Private-Network") &&
        headers.contentLength <= 0 && !headers.containsHeader(HttpHeaders.TRANSFER_ENCODING)
}

internal fun readPublicBody(exchange: ServerWebExchange): Mono<ByteArray> =
    DataBufferUtils.join(exchange.request.body, REQUEST_LIMIT)
        .map { buffer ->
            try {
                ByteArray(buffer.readableByteCount()).also { buffer.read(it) }
            } finally {
                DataBufferUtils.release(buffer)
            }
        }
        .timeout(Duration.ofSeconds(2), Mono.empty())
        .onErrorResume(DataBufferLimitException::class.java) { Mono.empty() }
        .defaultIfEmpty(ByteArray(0))

internal fun serendipityClient(
    tls: SslContext? = null,
    web: Boolean = false,
    resolver: AddressResolverGroup<InetSocketAddress>? = null,
): WebClient {
    var client = HttpClient.newConnection().protocol(HttpProtocol.HTTP11).noProxy()
        .option(ChannelOption.CONNECT_TIMEOUT_MILLIS, 1_000)
        .disableRetry(true).followRedirect(false)
    client = if (resolver == null) client.resolver { it.searchDomains(emptyList()) } else client.resolver(resolver)
    if (tls != null) client = client.secure { it.sslContext(tls).handshakeTimeout(Duration.ofSeconds(3)) }
    if (web) client = client.doOnRequest { request, _ ->
        // Reactor adds defaults before REQUEST_PREPARED. Only these wire headers may reach web.
        val headers = request.requestHeaders()
        for (header in headers.names()) {
            if (header.lowercase() !in WEB_HEADERS) headers.remove(header)
        }
    }
    return WebClient.builder().clientConnector(ReactorClientHttpConnector(client))
        .codecs { it.defaultCodecs().maxInMemorySize(8_192) }.build()
}

private val WEB_HEADERS = setOf("host", "content-type", "content-length", "connection",
    SERENDIPITY_CLIENT_HEADER.lowercase(), SERENDIPITY_IP_HEADER.lowercase())

internal class SerendipityListener(
    private val server: DisposableServer? = null,
    private val channels: DefaultChannelGroup? = null,
) : AutoCloseable {
    val port: Int get() = checkNotNull(server).port()
    fun awaitShutdown() = checkNotNull(server).onDispose().block()
    override fun close() {
        try {
            server?.disposeNow(Duration.ofSeconds(5))
        } finally {
            channels?.close()?.awaitUninterruptibly(5_000)
        }
    }
}

internal fun bindSerendipity(
    host: String, port: Int, tls: SslContext? = null, handler: (ServerWebExchange) -> Mono<Void>,
): SerendipityListener {
    val channels = DefaultChannelGroup(GlobalEventExecutor.INSTANCE, true)
    var server = HttpServer.create().host(host).port(port).protocol(HttpProtocol.HTTP11)
        .forwarded(false).channelGroup(channels).idleTimeout(Duration.ofSeconds(35))
    if (tls != null) server = server.secure { it.sslContext(tls).handshakeTimeout(Duration.ofSeconds(3)) }
    val adapter = ReactorHttpHandlerAdapter(HttpWebHandlerAdapter(WebHandler(handler)))
    val socket = server.handle { request, response ->
        if (tls != null && !currentPeerCertificate(request)) {
            response.status(HttpStatus.UNAUTHORIZED.value()).send().then()
        } else adapter.apply(request, response)
    }.bindNow(Duration.ofSeconds(5))
    return SerendipityListener(socket, channels)
}

private fun currentPeerCertificate(request: HttpServerRequest): Boolean {
    var valid = false
    request.withConnection { connection ->
        valid = runCatching {
            val ssl = checkNotNull(connection.channel().pipeline().get(SslHandler::class.java))
            (ssl.engine().session.peerCertificates.first() as X509Certificate).checkValidity()
        }.isSuccess
    }
    return valid
}

internal fun startSerendipityGateway(
    clientKey: String,
    root: Path = SERENDIPITY_TLS_ROOT,
    bindHost: String = "0.0.0.0",
    port: Int = 8443,
    webTarget: URI = URI.create("https://$WEB_DNS:8443"),
    resolver: AddressResolverGroup<InetSocketAddress>? = null,
): SerendipityListener {
    val identity = SerendipityIdentity(clientKey, false)
    val ingress = SerendipityTls(root.resolve("ingress"))
    val egress = SerendipityTls(root.resolve("egress"))
    ingress.requireIndependent(egress)
    val handler = SerendipityHandler(SERENDIPITY_PUBLIC_HOST, SERENDIPITY_ORIGIN, false,
        identity, webTarget, serendipityClient(egress.client(GATEWAY_CLIENT_DNS, WEB_DNS), web = true, resolver = resolver),
        "$WEB_DNS:8443")
    return bindSerendipity(bindHost, port, ingress.server(GATEWAY_DNS, RELAY_DNS), handler::handle)
}
