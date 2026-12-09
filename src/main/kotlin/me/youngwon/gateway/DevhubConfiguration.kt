package me.youngwon.gateway

import java.net.URI
import org.springframework.beans.factory.annotation.Value
import org.springframework.cloud.gateway.route.RouteLocator
import org.springframework.cloud.gateway.route.builder.RouteLocatorBuilder
import org.springframework.context.annotation.Bean
import org.springframework.context.annotation.Configuration
import org.springframework.core.annotation.Order
import org.springframework.http.HttpHeaders
import org.springframework.http.HttpMethod
import org.springframework.security.authorization.AuthorizationDecision
import org.springframework.security.authorization.AuthorizationResult
import org.springframework.security.authorization.ReactiveAuthorizationManager
import org.springframework.security.config.web.server.ServerHttpSecurity
import org.springframework.security.oauth2.server.resource.authentication.JwtAuthenticationToken
import org.springframework.security.oauth2.server.resource.web.server.authentication.ServerBearerTokenAuthenticationConverter
import org.springframework.security.web.server.SecurityWebFilterChain
import org.springframework.security.web.server.authorization.AuthorizationContext
import org.springframework.security.web.server.context.NoOpServerSecurityContextRepository
import org.springframework.security.web.server.savedrequest.NoOpServerRequestCache
import org.springframework.security.web.server.util.matcher.ServerWebExchangeMatcher
import org.springframework.security.web.server.util.matcher.ServerWebExchangeMatcher.MatchResult
import org.springframework.util.AntPathMatcher
import org.springframework.web.cors.CorsConfiguration
import org.springframework.web.server.ServerWebExchange
import reactor.core.publisher.Mono

@Configuration(proxyBeanMethods = false)
class DevhubConfiguration(
    @param:Value("\${gateway.devhub.host}") private val host: String,
    @Value("\${gateway.devhub.base-url}") baseUrl: String,
    @param:Value("\${gateway.devhub.audience}") private val audience: String,
    @param:Value("\${gateway.devhub.owner-subject}") private val owner: String,
    @param:Value("\${gateway.devhub.frontend-origin}") private val frontendOrigin: String,
    @Value("\${gateway.portfolio.host}") portfolioHost: String,
    @Value("\${gateway.auth.audience}") portfolioAudience: String,
) {
    private val upstream = baseUrl.takeUnless(String::isBlank)?.let { originUri("DEVHUB_BASE_URL", it) }

    init {
        if (upstream != null) {
            require(host.isNotBlank() && host == URI("http://$host").host &&
                !AntPathMatcher(".").match(portfolioHost.lowercase(), host.lowercase())) {
                "DEVHUB_HOST must be a hostname distinct from PORTFOLIO_HOST."
            }
            require(audience.isNotBlank() && audience != portfolioAudience) {
                "DEVHUB_API_AUDIENCE must differ from the Portfolio audience."
            }
            val googleSubject = owner.removePrefix("google:")
            require(owner.startsWith("google:") && googleSubject.length in 1..255 && googleSubject.all { it.code in 33..126 }) {
                "DEVHUB_OWNER_SUBJECT must be a nonblank google:<Google sub> when Devhub is enabled."
            }
            originUri("DEVHUB_FRONTEND_ORIGIN", frontendOrigin)
        }
    }

    @Bean
    fun devhubRoutes(builder: RouteLocatorBuilder): RouteLocator {
        val routes = builder.routes()
        val target = upstream ?: return routes.build()
        return routes.route("devhub-api") { route ->
            route.predicate { exchange -> matchesHost(exchange) && (isSummary(exchange) || isTask(exchange)) }
                .filters { filters ->
                    filters.removeRequestHeader(HttpHeaders.AUTHORIZATION)
                        .removeRequestHeader("X-User-Id")
                        .dedupeResponseHeader(HttpHeaders.ACCESS_CONTROL_ALLOW_ORIGIN, "RETAIN_FIRST")
                }
                .uri(target)
        }.build()
    }

    @Bean
    @Order(2)
    fun devhubSecurity(
        http: ServerHttpSecurity,
        @Value("\${gateway.auth.issuer-uri}") issuer: String,
        @Value("\${gateway.auth.jwk-set-uri}") jwkSetUri: String,
    ): SecurityWebFilterChain {
        http.securityMatcher(matcher { upstream != null && matchesHost(it) })
        if (upstream == null) return http.build()

        val bearerTokens = ServerBearerTokenAuthenticationConverter()
        val ownerAccess = ReactiveAuthorizationManager<AuthorizationContext> { authentication, _ ->
            authentication.map<AuthorizationResult> { AuthorizationDecision(it is JwtAuthenticationToken && it.token.subject == owner) }
                .defaultIfEmpty(AuthorizationDecision(false))
        }

        return http
            .securityContextRepository(NoOpServerSecurityContextRepository.getInstance())
            .requestCache { it.requestCache(NoOpServerRequestCache.getInstance()) }
            .csrf { it.disable() }
            .cors { it.configurationSource(::corsConfiguration) }
            .authorizeExchange { exchanges ->
                exchanges.matchers(matcher(::isSummary)).permitAll()
                    .matchers(matcher(::isTask)).access(ownerAccess)
                    .anyExchange().denyAll()
            }
            .oauth2ResourceServer { server ->
                server.bearerTokenConverter { exchange ->
                    if (isTask(exchange)) bearerTokens.convert(exchange) else Mono.empty()
                }
                server.jwt { it.jwtDecoder(createJwtDecoder(issuer, jwkSetUri, audience)) }
            }
            .build()
    }

    private fun matchesHost(exchange: ServerWebExchange): Boolean =
        exchange.request.headers.host?.hostString.equals(host, ignoreCase = true)

    private fun isSummary(exchange: ServerWebExchange): Boolean =
        exchange.request.uri.rawPath == SUMMARY && exchange.request.method == HttpMethod.GET

    private fun isTask(exchange: ServerWebExchange): Boolean =
        exchange.request.uri.rawPath == TASKS &&
            (exchange.request.method == HttpMethod.GET || exchange.request.method == HttpMethod.POST)

    private fun corsConfiguration(exchange: ServerWebExchange): CorsConfiguration? {
        val methods = when (exchange.request.uri.rawPath) {
            SUMMARY -> listOf("GET")
            TASKS -> listOf("GET", "POST")
            else -> return null
        }
        return CorsConfiguration().apply {
            allowedOrigins = listOf(frontendOrigin)
            allowedMethods = methods
            allowedHeaders = listOf(HttpHeaders.AUTHORIZATION, HttpHeaders.CONTENT_TYPE)
        }
    }

    private fun matcher(predicate: (ServerWebExchange) -> Boolean) = ServerWebExchangeMatcher { exchange ->
        if (predicate(exchange)) MatchResult.match() else MatchResult.notMatch()
    }

    private fun originUri(setting: String, value: String): URI = URI.create(value).also { uri ->
        require(uri.scheme in listOf("http", "https") && !uri.host.isNullOrBlank() &&
            uri.rawPath in listOf("", "/") && uri.userInfo == null && uri.rawQuery == null && uri.rawFragment == null &&
            (uri.port == -1 || uri.port in 1..65535)) {
            "$setting must be an absolute HTTP(S) origin without a path, query, credentials or fragment."
        }
    }

    private companion object {
        const val SUMMARY = "/api/summary"
        const val TASKS = "/api/tasks"
    }
}
