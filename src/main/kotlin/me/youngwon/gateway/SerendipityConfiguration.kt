package me.youngwon.gateway

import java.net.URI
import org.springframework.beans.factory.annotation.Value
import org.springframework.cloud.gateway.route.RouteLocator
import org.springframework.cloud.gateway.route.builder.RouteLocatorBuilder
import org.springframework.context.annotation.Bean
import org.springframework.context.annotation.Configuration
import org.springframework.core.Ordered
import org.springframework.core.annotation.Order
import org.springframework.core.env.Environment
import org.springframework.http.HttpHeaders
import org.springframework.http.HttpMethod
import org.springframework.http.HttpStatus
import org.springframework.security.config.web.server.SecurityWebFiltersOrder
import org.springframework.security.config.web.server.ServerHttpSecurity
import org.springframework.security.web.server.SecurityWebFilterChain
import org.springframework.security.web.server.context.NoOpServerSecurityContextRepository
import org.springframework.security.web.server.savedrequest.NoOpServerRequestCache
import org.springframework.security.web.server.util.matcher.ServerWebExchangeMatcher.MatchResult
import org.springframework.util.AntPathMatcher
import org.springframework.web.server.WebFilter

@Configuration(proxyBeanMethods = false)
class SerendipityConfiguration(
    environment: Environment,
    @Value("\${gateway.devhub.base-url}") baseUrl: String,
    @Value("\${gateway.portfolio.host}") portfolioHost: String,
    @param:Value("\${gateway.devhub.serendipity-client-key}") private val clientKey: String,
    @Value("\${server.address}") bindAddress: String,
) {
    private val local = environment.matchesProfiles("local")
    private val role = serendipityRole(System.getenv("SERENDIPITY_MTLS_ROLE"))
    private val localTarget = baseUrl.takeIf { local && clientKey.isNotBlank() && it.isNotBlank() }?.let(URI::create)
    private val localHandler = localTarget?.let {
        require(bindAddress == "127.0.0.1" && it.host == "127.0.0.1" && it.scheme == "http") {
            "The local Serendipity route requires loopback Gateway and DevHub addresses."
        }
        require(!AntPathMatcher(".").match(portfolioHost.lowercase(), "localhost"))
        SerendipityHandler("localhost", "http://localhost:5173", true, SerendipityIdentity(clientKey, true),
            it, serendipityClient())
    }

    init {
        require(role == null || (role == SerendipityRole.GATEWAY && !local)) {
            "Only the Gateway mTLS role may start the regular Gateway, without the local profile."
        }
    }

    @Bean(destroyMethod = "close")
    internal fun serendipityListener() =
        if (role == SerendipityRole.GATEWAY) startSerendipityGateway(clientKey) else SerendipityListener()

    @Bean
    @Order(Ordered.HIGHEST_PRECEDENCE + 20)
    fun reserveSerendipityOnMainPort(): WebFilter = WebFilter { exchange, chain ->
        val rawPath = exchange.request.uri.rawPath
        val path = exchange.request.uri.path
        val normalized = path?.let { URI(null, null, it, null).normalize().path }
        if (!local && (reserved(rawPath) || reserved(path) || reserved(normalized))) {
            val publicHost = exchange.request.headers.host?.hostString.equals(SERENDIPITY_PUBLIC_HOST, ignoreCase = true)
            exchange.response.statusCode = if (publicHost) HttpStatus.UNAUTHORIZED else HttpStatus.NOT_FOUND
            exchange.response.headers.set(HttpHeaders.CACHE_CONTROL, "no-store")
            exchange.response.setComplete()
        } else chain.filter(exchange)
    }

    private fun reserved(path: String?) = path == SERENDIPITY_PREFIX || path?.startsWith("$SERENDIPITY_PREFIX/") == true

    @Bean
    @Order(0)
    fun serendipitySecurity(http: ServerHttpSecurity): SecurityWebFilterChain = http
        .securityMatcher { exchange ->
            if (localHandler?.matches(exchange) == true) MatchResult.match() else MatchResult.notMatch()
        }
        .securityContextRepository(NoOpServerSecurityContextRepository.getInstance())
        .requestCache { it.requestCache(NoOpServerRequestCache.getInstance()) }
        .csrf { it.disable() }
        .cors { it.disable() }
        .addFilterBefore({ exchange, chain ->
            if (exchange.request.method == HttpMethod.OPTIONS) checkNotNull(localHandler).preflight(exchange)
            else chain.filter(exchange)
        }, SecurityWebFiltersOrder.AUTHORIZATION)
        .authorizeExchange { it.anyExchange().permitAll() }
        .build()

    @Bean
    fun serendipityRoute(builder: RouteLocatorBuilder): RouteLocator {
        val routes = builder.routes()
        val handler = localHandler ?: return routes.build()
        return routes.route("devhub-serendipity-local") { route ->
            route.predicate(handler::matches).filters { filters ->
                filters.filter { exchange, _ -> handler.handle(exchange) }
            }.uri(checkNotNull(localTarget))
        }.build()
    }
}
