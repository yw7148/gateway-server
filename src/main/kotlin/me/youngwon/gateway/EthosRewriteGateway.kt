package me.youngwon.gateway

import io.netty.buffer.Unpooled
import io.netty.channel.ChannelOption
import io.netty.resolver.AddressResolverGroup
import java.io.ByteArrayOutputStream
import java.net.InetSocketAddress
import java.net.URI
import java.nio.ByteBuffer
import java.nio.charset.CharacterCodingException
import java.security.MessageDigest
import java.time.Duration
import java.util.concurrent.Semaphore
import java.util.concurrent.atomic.AtomicLong
import org.springframework.core.Ordered
import org.springframework.core.io.buffer.DataBufferLimitException
import org.springframework.core.io.buffer.DataBufferUtils
import org.springframework.http.HttpHeaders
import org.springframework.http.HttpMethod
import org.springframework.http.HttpStatus
import org.springframework.http.MediaType
import org.springframework.http.server.reactive.ServerHttpRequest
import org.springframework.http.server.reactive.ServerHttpRequestDecorator
import org.springframework.http.server.reactive.ServerHttpResponse
import org.springframework.web.server.ServerWebExchange
import org.springframework.web.server.WebFilter
import org.springframework.web.server.WebFilterChain
import reactor.core.publisher.Mono
import reactor.netty.http.client.HttpClient
import reactor.netty.http.server.HttpServerRequest
import tools.jackson.core.JacksonException
import tools.jackson.core.StreamReadFeature
import tools.jackson.databind.DeserializationFeature
import tools.jackson.databind.JsonNode
import tools.jackson.databind.json.JsonMapper

/** Handles the reserved Ethos path before the user and public proxy chains. */
class EthosRewriteGateway internal constructor(
    configuredOrigin: URI?,
    private val serviceToken: String,
    private val internalToken: String,
    resolver: AddressResolverGroup<InetSocketAddress>? = null,
) : WebFilter, Ordered {
    private val enabled = configuredOrigin?.toString() == HOME_ORIGIN && HEX.matches(serviceToken) && HEX.matches(internalToken) &&
        !tokensEqual(serviceToken, internalToken)
    private val intake = Semaphore(16)
    private val upstreamSlots = Semaphore(4)
    private val rejectedArrivals = ArrivalLimit()
    private val authenticatedArrivals = ArrivalLimit()
    private val http = HttpClient.newConnection()
        .let { if (resolver == null) it.resolver { spec -> spec.searchDomains(emptyList()) } else it.resolver(resolver) }
        .noProxy()
        .disableRetry(true)
        .followRedirect(false)
        .option(ChannelOption.CONNECT_TIMEOUT_MILLIS, 1500)

    override fun getOrder(): Int = Ordered.HIGHEST_PRECEDENCE + 10

    override fun filter(exchange: ServerWebExchange, chain: WebFilterChain): Mono<Void> {
        val request = exchange.request
        if (request.uri.rawPath != PUBLIC_PATH && request.uri.rawPath != INTERNAL_PATH) {
            return chain.filter(exchange)
        }

        val response = exchange.response
        response.headers.cacheControl = "no-store"
        val headers = request.headers
        val host = headers.getFirst(HttpHeaders.HOST)
        val rejection = when {
            request.uri.rawPath == INTERNAL_PATH || !enabled -> HttpStatus.NOT_FOUND
            !host.equals(HOST, ignoreCase = true) && !host.equals("$HOST:443", ignoreCase = true) ->
                HttpStatus.NOT_FOUND
            ServerHttpRequestDecorator.getNativeRequest<HttpServerRequest>(request).uri() != PUBLIC_PATH ->
                HttpStatus.BAD_REQUEST
            request.method != HttpMethod.POST -> HttpStatus.METHOD_NOT_ALLOWED
            headers.headerSet().any { it.value.size != 1 } -> HttpStatus.BAD_REQUEST
            headers.containsHeader(HttpHeaders.ORIGIN) -> HttpStatus.FORBIDDEN
            headers.contentLength > MAX_REQUEST_BYTES -> HttpStatus.CONTENT_TOO_LARGE
            !isJson(headers.getFirst(HttpHeaders.CONTENT_TYPE)) || headers.containsHeader(HttpHeaders.CONTENT_ENCODING) ->
                HttpStatus.UNSUPPORTED_MEDIA_TYPE
            else -> null
        }
        if (rejection != null) {
            if (rejection == HttpStatus.METHOD_NOT_ALLOWED) response.headers.allow = setOf(HttpMethod.POST)
            return write(response, failure(rejection))
        }

        val authorization = headers.getFirst(HttpHeaders.AUTHORIZATION).orEmpty()
        val suppliedToken = authorization.removePrefix("Bearer ")
        if (suppliedToken == authorization || !HEX.matches(suppliedToken) || !tokensEqual(serviceToken, suppliedToken)) {
            return write(response, rejectCredential(HttpStatus.UNAUTHORIZED))
        }
        val client = headers.getFirst(CLIENT_HEADER).orEmpty()
        if (!HEX.matches(client)) return write(response, rejectCredential(HttpStatus.BAD_REQUEST))

        return Mono.defer {
            if (!authenticatedArrivals.admit()) return@defer write(response, BUSY)
            val admitted = withSlot(intake, RejectedRequest(BUSY)) { readRequest(request, client) }
                .flatMap(::rewrite)
                .timeout(Duration.ofSeconds(28), Mono.just(failure(HttpStatus.GATEWAY_TIMEOUT)))
                .onErrorReturn(failure(HttpStatus.BAD_GATEWAY))
            admitted.flatMap { write(response, it) }
        }
    }

    // Rejections have their own budget so a header-only check can always admit valid credentials.
    private fun rejectCredential(status: HttpStatus): Reply =
        if (rejectedArrivals.admit()) failure(status) else BUSY

    private fun readRequest(request: ServerHttpRequest, client: String): Mono<AdmittedRequest> =
        DataBufferUtils.join(request.body, MAX_REQUEST_BYTES)
            .map { buffer ->
                try {
                    ByteArray(buffer.readableByteCount()).also { buffer.read(it) }
                } finally {
                    DataBufferUtils.release(buffer)
                }
            }
            .defaultIfEmpty(byteArrayOf())
            .map { body -> validateRequest(client, body) }
            .onErrorReturn(DataBufferLimitException::class.java, RejectedRequest(failure(HttpStatus.CONTENT_TOO_LARGE)))
            .timeout(Duration.ofSeconds(2), Mono.just(RejectedRequest(failure(HttpStatus.REQUEST_TIMEOUT))))

    private fun validateRequest(client: String, body: ByteArray): AdmittedRequest {
        val json = parseJson(body)
        val keyword = json?.stringField("keyword")
        val prompt = json?.stringField("prompt")
        if (json?.isObject != true || json.size() != 2 || !validKeyword(keyword) ||
            prompt.isNullOrBlank() || prompt.length > 180 || !wellFormed(prompt)) {
            return RejectedRequest(failure(HttpStatus.BAD_REQUEST))
        }
        return RewriteRequest(client, body)
    }

    private fun rewrite(request: AdmittedRequest): Mono<Reply> {
        if (request is RejectedRequest) return Mono.just(request.reply)
        check(request is RewriteRequest)
        return withSlot(upstreamSlots, BUSY) { forward(request) }
    }

    private fun forward(request: RewriteRequest): Mono<Reply> =
        http.headers { headers ->
            headers.set(HttpHeaders.AUTHORIZATION, "Bearer $internalToken")
            headers.set(CLIENT_HEADER, request.client)
            headers.set(HttpHeaders.CONTENT_TYPE, MediaType.APPLICATION_JSON_VALUE)
            headers.set(HttpHeaders.ACCEPT, MediaType.APPLICATION_JSON_VALUE)
            headers.set(HttpHeaders.CACHE_CONTROL, "no-store")
            headers.setInt(HttpHeaders.CONTENT_LENGTH, request.body.size)
        }
            .post()
            .uri(HOME_REWRITE_TARGET)
            .send(Mono.fromSupplier { Unpooled.wrappedBuffer(request.body) })
            .response { response, body ->
                val status = response.status().code()
                val headers = response.responseHeaders()
                if (status != 200) {
                    Mono.just(upstreamFailure(status, headers.getAll(HttpHeaders.RETRY_AFTER)))
                } else if (!isJson(headers.getAll(HttpHeaders.CONTENT_TYPE).singleOrNull()) ||
                    headers.contains(HttpHeaders.CONTENT_ENCODING) ||
                    (headers.get(HttpHeaders.CONTENT_LENGTH)?.toLongOrNull() ?: 0) > MAX_RESPONSE_BYTES) {
                    Mono.just(failure(HttpStatus.BAD_GATEWAY))
                } else {
                    body.reduceWith({ ByteArrayOutputStream(MAX_RESPONSE_BYTES) }) { output, chunk ->
                        val size = chunk.readableBytes()
                        if (size > MAX_RESPONSE_BYTES - output.size()) {
                            throw DataBufferLimitException("Ethos response exceeds the byte limit")
                        }
                        chunk.readBytes(output, size)
                        output
                    }.map { validateResponse(it.toByteArray()) }
                }
            }
            .single()

    private fun <T : Any> withSlot(slots: Semaphore, busy: T, work: () -> Mono<T>): Mono<T> = Mono.using(
        slots::tryAcquire,
        { acquired -> if (acquired) work() else Mono.just(busy) },
        { acquired -> if (acquired) slots.release() },
        true,
    )

    private fun validateResponse(body: ByteArray): Reply {
        val json = parseJson(body)
        if (json?.isObject != true || json.size() != 2 || !validKeyword(json.stringField("keyword")) ||
            json.stringField("source") != "qwen") {
            return failure(HttpStatus.BAD_GATEWAY)
        }
        return Reply(HttpStatus.OK, body)
    }

    private fun upstreamFailure(code: Int, retryAfter: List<String>): Reply {
        val status = when (code) {
            400 -> HttpStatus.BAD_REQUEST
            408 -> HttpStatus.REQUEST_TIMEOUT
            413 -> HttpStatus.CONTENT_TOO_LARGE
            415 -> HttpStatus.UNSUPPORTED_MEDIA_TYPE
            422 -> HttpStatus.UNPROCESSABLE_CONTENT
            429 -> HttpStatus.TOO_MANY_REQUESTS
            503 -> HttpStatus.SERVICE_UNAVAILABLE
            504 -> HttpStatus.GATEWAY_TIMEOUT
            else -> HttpStatus.BAD_GATEWAY
        }
        val retry = if (code == 429 || code == 503) {
            retryAfter.singleOrNull()?.takeIf(RETRY_SECONDS::matches)?.toIntOrNull()?.takeIf { it <= 3600 }
        } else null
        return failure(status, retry)
    }

    private fun write(response: ServerHttpResponse, reply: Reply): Mono<Void> {
        response.statusCode = reply.status
        response.headers.contentType = MediaType.APPLICATION_JSON
        response.headers.contentLength = reply.body.size.toLong()
        reply.retryAfter?.let { response.headers.set(HttpHeaders.RETRY_AFTER, it.toString()) }
        return response.writeWith(Mono.fromSupplier { response.bufferFactory().wrap(reply.body) })
    }

    private sealed interface AdmittedRequest
    private class RejectedRequest(val reply: Reply) : AdmittedRequest
    private class RewriteRequest(val client: String, val body: ByteArray) : AdmittedRequest
    private class Reply(val status: HttpStatus, val body: ByteArray, val retryAfter: Int? = null)

    private class ArrivalLimit {
        private val nextArrival = AtomicLong(System.nanoTime())

        fun admit(): Boolean {
            val now = System.nanoTime()
            val previous = nextArrival.getAndUpdate { next ->
                if (next - now >= ARRIVAL_BURST_NANOS) next else maxOf(next, now) + ARRIVAL_INTERVAL_NANOS
            }
            return previous - now < ARRIVAL_BURST_NANOS
        }
    }

    companion object {
        internal const val HOST = "devhub-api.youngwon.me"
        internal const val PUBLIC_PATH = "/api/devhub/lab/ethos/rewrite"
        internal const val INTERNAL_PATH = "/internal/ethos/rewrite"
        internal const val CLIENT_HEADER = "X-Ethos-Client"
        // Source: the home Gateway prod overlay at server #42, merge 17b84b5.
        internal const val HOME_ORIGIN = "http://devhub.devhub.svc.cluster.local:8080"
        private val HOME_REWRITE_TARGET = URI.create(HOME_ORIGIN + INTERNAL_PATH)
        private const val MAX_REQUEST_BYTES = 2048
        private const val MAX_RESPONSE_BYTES = 1024
        private const val ARRIVAL_INTERVAL_NANOS = 31_250_000L
        private const val ARRIVAL_BURST_NANOS = ARRIVAL_INTERVAL_NANOS * 128
        private val HEX = Regex("[0-9a-f]{64}")
        private val RETRY_SECONDS = Regex("[0-9]{1,4}")
        private val JSON = Regex("application/json(?:\\s*;\\s*charset\\s*=\\s*(?:utf-8|\"utf-8\"))?", RegexOption.IGNORE_CASE)
        private val MAPPER = JsonMapper.builder()
            .enable(StreamReadFeature.STRICT_DUPLICATE_DETECTION)
            .enable(DeserializationFeature.FAIL_ON_TRAILING_TOKENS)
            .build()
        private val ERROR_BODY = """{"error":"ethos_rewrite_failed"}""".toByteArray()
        private val BUSY = failure(HttpStatus.SERVICE_UNAVAILABLE, 1)

        private fun isJson(contentType: String?): Boolean = contentType != null && JSON.matches(contentType)

        private fun JsonNode.stringField(name: String): String? = get(name)?.takeIf(JsonNode::isString)?.stringValue()

        private fun parseJson(body: ByteArray): JsonNode? = try {
            val json = Charsets.UTF_8.newDecoder().decode(ByteBuffer.wrap(body)).toString()
            MAPPER.readTree(json)
        } catch (_: CharacterCodingException) {
            null
        } catch (_: JacksonException) {
            null
        }

        private fun failure(status: HttpStatus, retryAfter: Int? = null): Reply = Reply(status, ERROR_BODY, retryAfter)

        private fun tokensEqual(expected: String, supplied: String): Boolean =
            MessageDigest.isEqual(expected.toByteArray(Charsets.US_ASCII), supplied.toByteArray(Charsets.US_ASCII))

        private fun validKeyword(value: String?): Boolean = !value.isNullOrBlank() &&
            value.codePointCount(0, value.length) <= 24 && wellFormed(value)

        private fun wellFormed(value: String): Boolean = value.codePoints().noneMatch { it in 0xD800..0xDFFF }
    }
}
