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
import org.springframework.http.HttpStatus
import org.springframework.security.authorization.AuthorizationDecision
import org.springframework.security.authorization.AuthorizationResult
import org.springframework.security.config.web.server.SecurityWebFiltersOrder
import org.springframework.security.config.web.server.ServerHttpSecurity
import org.springframework.security.oauth2.core.OAuth2AuthenticationException
import org.springframework.security.oauth2.jwt.Jwt
import org.springframework.security.oauth2.server.resource.authentication.JwtAuthenticationConverter
import org.springframework.security.oauth2.server.resource.authentication.JwtAuthenticationToken
import org.springframework.security.oauth2.server.resource.authentication.JwtGrantedAuthoritiesConverter
import org.springframework.security.oauth2.server.resource.authentication.ReactiveJwtAuthenticationConverterAdapter
import org.springframework.security.oauth2.server.resource.web.server.authentication.ServerBearerTokenAuthenticationConverter
import org.springframework.security.web.server.SecurityWebFilterChain
import org.springframework.security.web.server.ServerAuthenticationEntryPoint
import org.springframework.security.web.server.context.NoOpServerSecurityContextRepository
import org.springframework.security.web.server.savedrequest.NoOpServerRequestCache
import org.springframework.security.web.server.util.matcher.ServerWebExchangeMatcher
import org.springframework.security.web.server.util.matcher.ServerWebExchangeMatcher.MatchResult
import org.springframework.util.AntPathMatcher
import org.springframework.web.cors.CorsConfiguration
import org.springframework.web.server.ResponseStatusException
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
    @param:Value("\${gateway.devhub.mcp-owner-subject}") private val mcpOwnerSubject: String,
) {
    private val upstream = baseUrl.takeUnless(String::isBlank)?.let { originUri("DEVHUB_BASE_URL", it) }
    private val mcpEnabled = upstream != null && mcpOwnerSubject.isNotEmpty()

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
        if (mcpEnabled) {
            require(host.equals(MCP_HOST, ignoreCase = true)) { "Devhub MCP requires DEVHUB_HOST=$MCP_HOST." }
            require(McpResource.entries.none { it.audience == audience || it.audience == portfolioAudience }) {
                "REST audiences must differ from the Devhub MCP resources."
            }
            require(MCP_OWNER_SUBJECT.matches(mcpOwnerSubject)) {
                "DEVHUB_MCP_OWNER_SUBJECT must contain a Google principal subject."
            }
        }
    }

    @Bean
    fun ethosRewriteGateway(
        @Value("\${gateway.devhub.ethos.service-token}") serviceToken: String,
        @Value("\${gateway.devhub.ethos.internal-token}") internalToken: String,
    ): EthosRewriteGateway = EthosRewriteGateway(
        upstream?.takeIf { host.equals(EthosRewriteGateway.HOST, ignoreCase = true) },
        serviceToken,
        internalToken,
    )

    @Bean
    fun devhubRoutes(builder: RouteLocatorBuilder): RouteLocator {
        val routes = builder.routes()
        val target = upstream ?: return routes.build()
        return routes.route("devhub-api") { route ->
            route.predicate { exchange ->
                matchesHost(exchange) && (isHealth(exchange) || isPublic(exchange) || isProtected(exchange) ||
                    mcpRequest(exchange) != null || isMcpMetadata(exchange))
            }
                .filters { filters ->
                    filters.removeRequestHeader(HttpHeaders.AUTHORIZATION)
                        .removeRequestHeader("X-User-Id")
                        .removeRequestHeader(EthosRewriteGateway.CLIENT_HEADER)
                        .removeRequestHeader(MCP_SUBJECT_HEADER)
                        .removeRequestHeader(MCP_SCOPES_HEADER)
                        .removeRequestHeader(SERENDIPITY_CLIENT_HEADER)
                        .removeRequestHeader(SERENDIPITY_IP_HEADER)
                        .dedupeResponseHeader(HttpHeaders.ACCESS_CONTROL_ALLOW_ORIGIN, "RETAIN_FIRST")
                        .filter { exchange, chain ->
                            val resource = mcpRequest(exchange) ?: return@filter chain.filter(exchange)

                            exchange.getPrincipal<JwtAuthenticationToken>()
                                .switchIfEmpty(Mono.error(ResponseStatusException(HttpStatus.FORBIDDEN)))
                                .flatMap { authentication ->
                                    val scopes = resource.grantedScopes(authentication.token)
                                        ?: return@flatMap Mono.error(ResponseStatusException(HttpStatus.FORBIDDEN))
                                    val request = exchange.request.mutate()
                                        .header(MCP_SUBJECT_HEADER, authentication.token.subject)
                                        .header(MCP_SCOPES_HEADER, scopes.joinToString(" "))
                                        .build()
                                    chain.filter(exchange.mutate().request(request).build())
                                }
                        }
                }
                .uri(target)
        }.build()
    }

    @Bean
    @Order(2)
    fun devhubMcpSecurity(
        http: ServerHttpSecurity,
        @Value("\${gateway.auth.issuer-uri}") issuer: String,
        @Value("\${gateway.auth.jwk-set-uri}") jwkSetUri: String,
    ): SecurityWebFilterChain = mcpSecurity(http, issuer, jwkSetUri, McpResource.DRAFTS)

    @Bean
    @Order(2)
    fun devhubScrumMcpSecurity(
        http: ServerHttpSecurity,
        @Value("\${gateway.auth.issuer-uri}") issuer: String,
        @Value("\${gateway.auth.jwk-set-uri}") jwkSetUri: String,
    ): SecurityWebFilterChain = mcpSecurity(http, issuer, jwkSetUri, McpResource.SCRUM)

    private fun mcpSecurity(
        http: ServerHttpSecurity,
        issuer: String,
        jwkSetUri: String,
        resource: McpResource,
    ): SecurityWebFilterChain {
        http.securityMatcher(matcher { matchesHost(it) && mcpRequest(it) == resource })
        if (!mcpEnabled) return http.build()

        val challenge = ServerAuthenticationEntryPoint { exchange, exception ->
            val error = if (exception is OAuth2AuthenticationException) "invalid_token" else null
            exchange.response.headers.set(HttpHeaders.WWW_AUTHENTICATE, resource.challenge(error, resource.scopes.joinToString(" ")))
            exchange.response.statusCode = HttpStatus.UNAUTHORIZED
            exchange.response.setComplete()
        }

        return http
            .securityContextRepository(NoOpServerSecurityContextRepository.getInstance())
            .requestCache { it.requestCache(NoOpServerRequestCache.getInstance()) }
            .csrf { it.disable() }
            .addFilterBefore({ exchange, chain ->
                val origin = exchange.request.headers[HttpHeaders.ORIGIN]
                when {
                    origin != null && origin != listOf(MCP_ORIGIN) -> {
                        exchange.response.statusCode = HttpStatus.FORBIDDEN
                        exchange.response.setComplete()
                    }
                    exchange.request.queryParams.containsKey("access_token") -> {
                        exchange.response.headers.set(HttpHeaders.WWW_AUTHENTICATE, resource.challenge("invalid_request"))
                        exchange.response.statusCode = HttpStatus.BAD_REQUEST
                        exchange.response.setComplete()
                    }
                    else -> chain.filter(exchange)
                }
            }, SecurityWebFiltersOrder.AUTHENTICATION)
            .authorizeExchange { exchanges ->
                exchanges.anyExchange().access { authentication, _ ->
                    authentication.ofType(JwtAuthenticationToken::class.java)
                        .filter { it.isAuthenticated }
                        .map<AuthorizationResult> {
                            AuthorizationDecision(isMcpOwner(it.token) && resource.grantedScopes(it.token) != null)
                        }
                        .defaultIfEmpty(AuthorizationDecision(false))
                }
            }
            .exceptionHandling { exceptions ->
                exceptions.authenticationEntryPoint(challenge)
                exceptions.accessDeniedHandler { exchange, _ ->
                    exchange.getPrincipal<JwtAuthenticationToken>().filter { isMcpOwner(it.token) }.hasElement()
                        .flatMap { scopeDenied ->
                            if (scopeDenied) {
                                exchange.response.headers.set(HttpHeaders.WWW_AUTHENTICATE, resource.challenge("insufficient_scope"))
                            }
                            exchange.response.statusCode = HttpStatus.FORBIDDEN
                            exchange.response.setComplete()
                        }
                }
            }
            .oauth2ResourceServer { server ->
                server.authenticationEntryPoint(challenge)
                server.jwt {
                    it.jwtDecoder(createJwtDecoder(issuer, jwkSetUri, resource.audience, requireSingleAudience = true))
                    it.jwtAuthenticationConverter { jwt -> Mono.just(JwtAuthenticationToken(jwt, emptyList())) }
                }
            }
            .build()
    }

    @Bean
    @Order(3)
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
                exchanges.matchers(matcher { isHealth(it) || isPublic(it) || isMcpMetadata(it) }).permitAll()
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

    private fun mcpRequest(exchange: ServerWebExchange): McpResource? {
        if (!mcpEnabled || exchange.request.method !in listOf(HttpMethod.GET, HttpMethod.POST)) return null
        return McpResource.entries.firstOrNull { it.path == exchange.request.uri.rawPath }
    }

    private fun isMcpMetadata(exchange: ServerWebExchange): Boolean =
        mcpEnabled && exchange.request.method in listOf(HttpMethod.GET, HttpMethod.HEAD) &&
            McpResource.entries.any { it.metadataPath == exchange.request.uri.rawPath }

    private fun isMcpOwner(jwt: Jwt): Boolean =
        jwt.subject == mcpOwnerSubject && (jwt.claims["roles"] as? Collection<*>)?.contains("ADMIN") == true

    private enum class McpResource(val path: String, val scopes: List<String>) {
        DRAFTS("/mcp", listOf("devhub:drafts:read", "devhub:drafts:write", "devhub:drafts:publish")),
        SCRUM("/mcp/scrum", listOf("devhub:scrums:read", "devhub:scrums:write"));

        val audience = "$MCP_ORIGIN$path"
        val metadataPath = "/.well-known/oauth-protected-resource$path"
        private val readScope = scopes.first()

        fun grantedScopes(jwt: Jwt): List<String>? {
            val granted = (jwt.claims["scope"] as? String)?.split(' ') ?: return null
            if (readScope !in granted) return null
            // Older draft tokens can carry unrelated scopes. Scrum scopes are reserved for their own resource.
            val disallowed = when (this) {
                DRAFTS -> granted.any { it.startsWith("devhub:scrums:") }
                SCRUM -> granted.any { it !in scopes }
            }
            return scopes.filter { it in granted }.takeUnless { disallowed }
        }

        fun challenge(error: String?, scopes: String = readScope): String {
            val discovery = "resource_metadata=\"$MCP_ORIGIN$metadataPath\", scope=\"$scopes\""
            return if (error == null) "Bearer $discovery" else "Bearer error=\"$error\", $discovery"
        }
    }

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
        CATEGORY.matches(path) || path == "$WORKSHOP/settings" || WORKSHOP_READ.matches(path) || WORKSHOP_DECISION.matches(path) -> listOf("PUT")
        path == "$WORKSHOP/scrums" || WORKSHOP_MESSAGES.matches(path) || WORKSHOP_RETRY.matches(path) -> listOf("POST")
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
        const val MCP_HOST = "devhub-api.youngwon.me"
        const val MCP_ORIGIN = "https://$MCP_HOST"
        const val MCP_SUBJECT_HEADER = "X-Devhub-Mcp-Subject"
        const val MCP_SCOPES_HEADER = "X-Devhub-Mcp-Scopes"
        val MCP_OWNER_SUBJECT = Regex("google:[A-Za-z0-9_-]+")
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
        val NOTE = Regex("/api/notes/[1-9][0-9]{0,18}")
        val PUBLICATION = Regex("/api/(tasks|notes)/[1-9][0-9]{0,18}/publication")
        val CATEGORY = Regex("/api/(tasks|notes)/$ID/category")
    }
}
