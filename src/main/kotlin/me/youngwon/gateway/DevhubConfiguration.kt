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
import org.springframework.security.config.web.server.ServerHttpSecurity
import org.springframework.security.oauth2.server.resource.authentication.JwtAuthenticationConverter
import org.springframework.security.oauth2.server.resource.authentication.JwtGrantedAuthoritiesConverter
import org.springframework.security.oauth2.server.resource.authentication.ReactiveJwtAuthenticationConverterAdapter
import org.springframework.security.oauth2.server.resource.web.server.authentication.ServerBearerTokenAuthenticationConverter
import org.springframework.security.web.server.SecurityWebFilterChain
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
            originUri("DEVHUB_FRONTEND_ORIGIN", frontendOrigin)
        }
    }

    @Bean
    fun devhubRoutes(builder: RouteLocatorBuilder): RouteLocator {
        val routes = builder.routes()
        val target = upstream ?: return routes.build()
        return routes.route("devhub-api") { route ->
            route.predicate { exchange -> matchesHost(exchange) && (isHealth(exchange) || isPublic(exchange) || isProtected(exchange)) }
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
        val authorities = JwtGrantedAuthoritiesConverter().apply {
            setAuthoritiesClaimName("roles")
            setAuthorityPrefix("ROLE_")
        }
        val authentication = JwtAuthenticationConverter().apply {
            setJwtGrantedAuthoritiesConverter(authorities)
        }

        return http
            .securityContextRepository(NoOpServerSecurityContextRepository.getInstance())
            .requestCache { it.requestCache(NoOpServerRequestCache.getInstance()) }
            .csrf { it.disable() }
            .cors { it.configurationSource(::corsConfiguration) }
            .authorizeExchange { exchanges ->
                exchanges.matchers(matcher { isHealth(it) || isPublic(it) }).permitAll()
                    .matchers(matcher(::isProtected)).hasRole("ADMIN")
                    .anyExchange().denyAll()
            }
            .oauth2ResourceServer { server ->
                server.bearerTokenConverter { exchange ->
                    if (isProtected(exchange)) bearerTokens.convert(exchange) else Mono.empty()
                }
                server.jwt {
                    it.jwtDecoder(createJwtDecoder(issuer, jwkSetUri, audience))
                    it.jwtAuthenticationConverter(ReactiveJwtAuthenticationConverterAdapter(authentication))
                }
            }
            .build()
    }

    private fun matchesHost(exchange: ServerWebExchange): Boolean =
        exchange.request.headers.host?.hostString.equals(host, ignoreCase = true)

    private fun isHealth(exchange: ServerWebExchange): Boolean =
        exchange.request.uri.rawPath == "/healthz" && exchange.request.method == HttpMethod.GET

    private fun isPublic(exchange: ServerWebExchange): Boolean =
        exchange.request.uri.rawPath == PUBLIC_NOTES &&
            exchange.request.method.name() in listOf("GET", "HEAD")

    private fun isProtected(exchange: ServerWebExchange): Boolean =
        exchange.request.uri.rawPath != PUBLIC_NOTES &&
            exchange.request.method.name() in allowedMethods(exchange.request.uri.rawPath).orEmpty()

    private fun allowedMethods(path: String): List<String>? = when {
        path == SUMMARY -> listOf("GET")
        path == TASKS -> listOf("GET", "POST")
        path == NOTES -> listOf("GET", "HEAD", "POST")
        path == PUBLIC_NOTES -> listOf("GET", "HEAD")
        path == WORKSHOP || WORKSHOP_THREAD.matches(path) -> listOf("GET", "HEAD")
        path == "$WORKSHOP/settings" || WORKSHOP_READ.matches(path) || WORKSHOP_DECISION.matches(path) -> listOf("PUT")
        path == "$WORKSHOP/scrums" || WORKSHOP_MESSAGES.matches(path) || WORKSHOP_RETRY.matches(path) -> listOf("POST")
        INTERVIEW_NOTE.matches(path) -> listOf("GET", "HEAD", "POST")
        INTERVIEW_POST.matches(path) -> listOf("POST")
        INTERVIEW_PUT.matches(path) -> listOf("PUT")
        NOTE.matches(path) || PUBLICATION.matches(path) -> listOf("PUT", "DELETE")
        else -> null
    }

    private fun corsConfiguration(exchange: ServerWebExchange): CorsConfiguration? {
        val methods = allowedMethods(exchange.request.uri.rawPath) ?: return null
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
        const val NOTES = "/api/notes"
        const val PUBLIC_NOTES = "/api/public/notes"
        const val WORKSHOP = "/api/workshop"
        const val ID = "[1-9][0-9]{0,18}"
        const val UUID = "[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}"
        val WORKSHOP_THREAD = Regex("$WORKSHOP/notes/$ID")
        val WORKSHOP_MESSAGES = Regex("$WORKSHOP/notes/$ID/messages")
        val WORKSHOP_READ = Regex("$WORKSHOP/notes/$ID/read")
        val WORKSHOP_DECISION = Regex("$WORKSHOP/scrums/$UUID/items/$ID/decision")
        val WORKSHOP_RETRY = Regex("$WORKSHOP/jobs/$UUID/retry")
        const val INTERVIEW = "/api/interviews/notes/$ID"
        val INTERVIEW_NOTE = Regex(INTERVIEW)
        val INTERVIEW_POST = Regex("$INTERVIEW/$UUID/(answers|retry)")
        val INTERVIEW_PUT = Regex("$INTERVIEW/$UUID/(draft|state)")
        val NOTE = Regex("/api/notes/[1-9][0-9]{0,18}")
        val PUBLICATION = Regex("/api/(tasks|notes)/[1-9][0-9]{0,18}/publication")
    }
}
