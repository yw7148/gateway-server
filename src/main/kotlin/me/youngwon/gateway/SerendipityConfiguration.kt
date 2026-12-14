package me.youngwon.gateway

import io.netty.channel.ChannelOption
import io.netty.handler.codec.http.HttpHeaderNames
import java.net.InetSocketAddress
import java.net.URI
import java.time.Duration
import java.util.HexFormat
import javax.crypto.Mac
import javax.crypto.spec.SecretKeySpec
import org.springframework.beans.factory.annotation.Value
import org.springframework.cloud.gateway.route.RouteLocator
import org.springframework.cloud.gateway.route.builder.RouteLocatorBuilder
import org.springframework.context.annotation.Bean
import org.springframework.context.annotation.Configuration
import org.springframework.core.annotation.Order
import org.springframework.core.env.Environment
import org.springframework.core.io.buffer.DataBufferLimitException
import org.springframework.core.io.buffer.DataBufferUtils
import org.springframework.http.HttpHeaders
import org.springframework.http.HttpMethod
import org.springframework.http.HttpStatus
import org.springframework.http.MediaType
import org.springframework.http.client.reactive.ReactorClientHttpConnector
import org.springframework.http.server.reactive.ServerHttpRequestDecorator
import org.springframework.security.config.web.server.SecurityWebFiltersOrder
import org.springframework.security.config.web.server.ServerHttpSecurity
import org.springframework.security.web.server.SecurityWebFilterChain
import org.springframework.security.web.server.context.NoOpServerSecurityContextRepository
import org.springframework.security.web.server.savedrequest.NoOpServerRequestCache
import org.springframework.security.web.server.util.matcher.ServerWebExchangeMatcher.MatchResult
import org.springframework.util.AntPathMatcher
import org.springframework.web.reactive.function.client.WebClient
import org.springframework.web.server.ServerWebExchange
import reactor.core.publisher.Mono
import reactor.netty.http.client.HttpClient
import reactor.netty.http.server.HttpServerRequest
import tools.jackson.databind.DeserializationFeature
import tools.jackson.databind.json.JsonMapper

@Configuration(proxyBeanMethods = false)
class SerendipityConfiguration(
    environment: Environment,
    @Value("\${gateway.devhub.base-url}") baseUrl: String,
    @Value("\${gateway.devhub.host}") devhubHost: String,
    @Value("\${gateway.devhub.frontend-origin}") frontendOrigin: String,
    @Value("\${gateway.portfolio.host}") portfolioHost: String,
    @Value("\${gateway.devhub.serendipity-client-key}") clientKey: String,
    @Value("\${server.address}") bindAddress: String,
) {
    private val local = environment.matchesProfiles("local")
    private val host = if (local) "127.0.0.1" else "devhub-api.youngwon.me"
    private val origin = if (local) "http://localhost:5173" else "https://devhub.youngwon.me"
    private val key = clientKey.takeUnless(String::isBlank)?.let {
        require(it.matches(Regex("[0-9a-fA-F]{64}"))) {
            "DEVHUB_SERENDIPITY_CLIENT_KEY must be a 32-byte key in hex."
        }
        SecretKeySpec(HexFormat.of().parseHex(it), HMAC)
    }
    private val upstream = baseUrl.takeIf { key != null && it.isNotBlank() }?.let(URI::create)
    private val json = JsonMapper.builder()
        .enable(DeserializationFeature.FAIL_ON_TRAILING_TOKENS, DeserializationFeature.FAIL_ON_READING_DUP_TREE_KEY)
        .build()
    private val client by lazy {
        WebClient.builder()
            .clientConnector(ReactorClientHttpConnector(
                HttpClient.create().option(ChannelOption.CONNECT_TIMEOUT_MILLIS, 1_000).disableRetry(true),
            ))
            .codecs { it.defaultCodecs().maxInMemorySize(8_192) }
            .build()
    }

    init {
        if (upstream != null) {
            require(!AntPathMatcher(".").match(portfolioHost.lowercase(), host)) {
                "The Serendipity host must be distinct from PORTFOLIO_HOST."
            }
            if (local) {
                require(bindAddress == "127.0.0.1" && upstream.host == "127.0.0.1") {
                    "The local Serendipity route requires loopback Gateway and DevHub addresses."
                }
            } else {
                require(devhubHost.equals(host, ignoreCase = true) && frontendOrigin == origin) {
                    "Serendipity requires the public DevHub API host and web origin."
                }
            }
        }
    }

    @Bean
    @Order(0)
    fun serendipitySecurity(http: ServerHttpSecurity): SecurityWebFilterChain = http
        .securityMatcher { exchange ->
            if (matches(exchange)) MatchResult.match() else MatchResult.notMatch()
        }
        .securityContextRepository(NoOpServerSecurityContextRepository.getInstance())
        .requestCache { it.requestCache(NoOpServerRequestCache.getInstance()) }
        .csrf { it.disable() }
        .cors { it.disable() }
        // WebFlux handles preflight before invoking route filters.
        .addFilterBefore({ exchange, chain ->
            if (exchange.request.method == HttpMethod.OPTIONS) preflight(exchange) else chain.filter(exchange)
        }, SecurityWebFiltersOrder.AUTHORIZATION)
        .authorizeExchange { it.anyExchange().permitAll() }
        .build()

    @Bean
    fun serendipityRoute(builder: RouteLocatorBuilder): RouteLocator {
        val routes = builder.routes()
        val target = upstream ?: return routes.build()
        return routes.route("devhub-serendipity") { route ->
            route.predicate(::matches)
                .filters { it.filter { exchange, _ -> generate(exchange, target) } }
                .uri(target)
        }.build()
    }

    private fun matches(exchange: ServerWebExchange): Boolean {
        if (upstream == null || exchange.request.uri.rawPath != SERENDIPITY_PATH) return false

        val request = nativeRequest(exchange)
        val authority = request.requestHeaders().getAll(HttpHeaderNames.HOST).singleOrNull() ?: return false
        val port = authority.substringAfter(':', "")
        return request.uri().substringBefore('?') == SERENDIPITY_PATH &&
            authority.substringBefore(':').equals(host, ignoreCase = true) &&
            (':' !in authority || (port.all { it in '0'..'9' } && port.toIntOrNull() in 1..65_535))
    }

    private fun generate(exchange: ServerWebExchange, target: URI): Mono<Void> {
        val headers = exchange.request.headers
        val response = exchange.response.headers
        setCacheHeaders(response)
        if (headers[HttpHeaders.ORIGIN] != listOf(origin)) return complete(exchange, HttpStatus.FORBIDDEN)

        response.accessControlAllowOrigin = origin
        response.accessControlExposeHeaders = listOf(HttpHeaders.RETRY_AFTER)
        if (exchange.request.method != HttpMethod.POST) {
            response.allow = setOf(HttpMethod.POST, HttpMethod.OPTIONS)
            return complete(exchange, HttpStatus.METHOD_NOT_ALLOWED)
        }
        if (nativeRequest(exchange).uri() != SERENDIPITY_PATH ||
            headers[HttpHeaders.CONTENT_TYPE]?.singleOrNull()?.let(::isJson) != true ||
            headers.containsHeader(HttpHeaders.CONTENT_ENCODING) || headers.contentLength > REQUEST_LIMIT
        ) {
            return complete(exchange, HttpStatus.BAD_REQUEST)
        }
        val address = (nativeRequest(exchange).connectionRemoteAddress() as? InetSocketAddress)?.address
            ?: return complete(exchange, HttpStatus.SERVICE_UNAVAILABLE)
        val clientId = Mac.getInstance(HMAC).apply { init(key) }.doFinal(address.address)
        return DataBufferUtils.join(exchange.request.body, REQUEST_LIMIT)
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
            .flatMap { body ->
                if (body.isEmpty()) complete(exchange, HttpStatus.BAD_REQUEST)
                else forward(target, HexFormat.of().formatHex(clientId), body)
                    .flatMap { respond(exchange, it) }
            }
    }

    private fun preflight(exchange: ServerWebExchange): Mono<Void> {
        val headers = exchange.request.headers
        val response = exchange.response.headers
        setCacheHeaders(response)
        if (headers[HttpHeaders.ORIGIN] != listOf(origin) || nativeRequest(exchange).uri() != SERENDIPITY_PATH ||
            headers[HttpHeaders.ACCESS_CONTROL_REQUEST_METHOD] != listOf("POST") ||
            !headers[HttpHeaders.ACCESS_CONTROL_REQUEST_HEADERS]?.singleOrNull()
                .equals(HttpHeaders.CONTENT_TYPE, ignoreCase = true) ||
            headers.containsHeader("Access-Control-Request-Private-Network") ||
            headers.contentLength > 0 || headers.containsHeader(HttpHeaders.TRANSFER_ENCODING)
        ) {
            return complete(exchange, HttpStatus.FORBIDDEN)
        }
        response.accessControlAllowOrigin = origin
        response.accessControlAllowMethods = listOf(HttpMethod.POST)
        response.accessControlAllowHeaders = listOf(HttpHeaders.CONTENT_TYPE)
        return complete(exchange, HttpStatus.OK)
    }

    private fun forward(target: URI, clientId: String, body: ByteArray): Mono<Result> =
        client.post().uri(target.resolve(SERENDIPITY_PATH))
            .contentType(MediaType.APPLICATION_JSON).accept(MediaType.APPLICATION_JSON)
            .header(SERENDIPITY_CLIENT_HEADER, clientId)
            .bodyValue(body)
            .exchangeToMono { upstream ->
                when (upstream.statusCode()) {
                    HttpStatus.OK -> {
                        if (upstream.headers().contentType().orElse(null)?.toString()?.let(::isJson) != true) {
                            Mono.just(unavailable)
                        } else upstream.bodyToMono(ByteArray::class.java).map(::success).defaultIfEmpty(unavailable)
                    }
                    HttpStatus.BAD_REQUEST -> Mono.just(Result(HttpStatus.BAD_REQUEST))
                    HttpStatus.TOO_MANY_REQUESTS -> {
                        val retryAfter = upstream.headers().header(HttpHeaders.RETRY_AFTER).singleOrNull()
                            ?.takeIf { it.matches(Regex("[1-9][0-9]?")) && it.toInt() <= 60 }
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

    private fun isJson(value: String): Boolean = runCatching {
        val type = MediaType.parseMediaType(value)
        type.equalsTypeAndSubtype(MediaType.APPLICATION_JSON) &&
            (type.parameters.isEmpty() || (type.parameters.size == 1 && type.charset == Charsets.UTF_8))
    }.getOrDefault(false)

    private fun nativeRequest(exchange: ServerWebExchange): HttpServerRequest =
        ServerHttpRequestDecorator.getNativeRequest(exchange.request)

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
        const val HMAC = "HmacSHA256"
        const val REQUEST_LIMIT = 1_024
        val unavailable = Result(HttpStatus.SERVICE_UNAVAILABLE)
    }
}

internal const val SERENDIPITY_PATH = "/api/devhub/lab/serendipity/ideas"
internal const val SERENDIPITY_CLIENT_HEADER = "X-Devhub-Serendipity-Client"
