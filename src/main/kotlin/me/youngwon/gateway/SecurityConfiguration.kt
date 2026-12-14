package me.youngwon.gateway

import java.time.Duration
import org.springframework.beans.factory.annotation.Value
import org.springframework.cloud.gateway.handler.predicate.HostRoutePredicateFactory
import org.springframework.context.annotation.Bean
import org.springframework.context.annotation.Configuration
import org.springframework.core.annotation.Order
import org.springframework.security.config.web.server.ServerHttpSecurity
import org.springframework.security.config.web.server.invoke
import org.springframework.security.oauth2.jwt.JwtAudienceValidator
import org.springframework.security.oauth2.jwt.JwtClaimNames
import org.springframework.security.oauth2.jwt.JwtClaimValidator
import org.springframework.security.oauth2.jwt.JwtIssuerValidator
import org.springframework.security.oauth2.jwt.JwtTimestampValidator
import org.springframework.security.oauth2.jwt.JwtValidators
import org.springframework.security.oauth2.jwt.NimbusReactiveJwtDecoder
import org.springframework.security.oauth2.jwt.ReactiveJwtDecoder
import org.springframework.security.oauth2.server.resource.authentication.JwtAuthenticationConverter
import org.springframework.security.oauth2.server.resource.authentication.JwtGrantedAuthoritiesConverter
import org.springframework.security.oauth2.server.resource.authentication.ReactiveJwtAuthenticationConverterAdapter
import org.springframework.security.web.server.SecurityWebFilterChain
import org.springframework.security.web.server.context.NoOpServerSecurityContextRepository
import org.springframework.security.web.server.savedrequest.NoOpServerRequestCache
import org.springframework.security.web.server.util.matcher.ServerWebExchangeMatcher.MatchResult
import org.springframework.security.web.server.util.matcher.ServerWebExchangeMatchers.pathMatchers

@Configuration(proxyBeanMethods = false)
class SecurityConfiguration {
    @Bean
    @Order(1)
    fun adminSecurity(
        http: ServerHttpSecurity,
        hosts: HostRoutePredicateFactory,
        @Value("\${gateway.portfolio.host}") portfolioHost: String,
        @Value("\${gateway.portfolio.admin-path-pattern}") adminPathPattern: String,
    ): SecurityWebFilterChain {
        val matchesPortfolioHost = hosts.apply(HostRoutePredicateFactory.Config().setPatterns(listOf(portfolioHost)))
        val adminPaths = pathMatchers(adminPathPattern)
        val authorities = JwtGrantedAuthoritiesConverter().apply {
            setAuthoritiesClaimName("roles")
            setAuthorityPrefix("ROLE_")
        }
        val authentication = JwtAuthenticationConverter().apply {
            setJwtGrantedAuthoritiesConverter(authorities)
        }

        return http {
            securityMatcher { exchange ->
                if (matchesPortfolioHost.test(exchange)) adminPaths.matches(exchange) else MatchResult.notMatch()
            }
            securityContextRepository = NoOpServerSecurityContextRepository.getInstance()
            requestCache { requestCache = NoOpServerRequestCache.getInstance() }
            csrf { disable() }
            authorizeExchange { authorize(anyExchange, hasRole("ADMIN")) }
            oauth2ResourceServer {
                jwt { jwtAuthenticationConverter = ReactiveJwtAuthenticationConverterAdapter(authentication) }
            }
        }
    }

    @Bean
    @Order(4)
    fun publicSecurity(http: ServerHttpSecurity): SecurityWebFilterChain = http {
        securityContextRepository = NoOpServerSecurityContextRepository.getInstance()
        requestCache { requestCache = NoOpServerRequestCache.getInstance() }
        csrf { disable() }
        authorizeExchange { authorize(anyExchange, permitAll) }
    }

    @Bean
    fun jwtDecoder(
        @Value("\${gateway.auth.issuer-uri}") issuer: String,
        @Value("\${gateway.auth.jwk-set-uri}") jwkSetUri: String,
        @Value("\${gateway.auth.audience}") audience: String,
    ): ReactiveJwtDecoder = createJwtDecoder(issuer, jwkSetUri, audience)
}

internal fun createJwtDecoder(
    issuer: String,
    jwkSetUri: String,
    audience: String,
    requireSingleAudience: Boolean = false,
): ReactiveJwtDecoder =
    NimbusReactiveJwtDecoder.withJwkSetUri(jwkSetUri).build().apply {
        val timestamps = JwtTimestampValidator(Duration.ZERO).apply {
            setAllowEmptyExpiryClaim(false)
        }
        setJwtValidator(JwtValidators.createDefaultWithValidators(
            timestamps,
            JwtIssuerValidator(issuer),
            if (requireSingleAudience) {
                JwtClaimValidator<List<String>>(JwtClaimNames.AUD) { it == listOf(audience) }
            } else JwtAudienceValidator(audience),
            JwtClaimValidator<String>(JwtClaimNames.SUB) { subject ->
                !subject.isNullOrBlank() && subject.none(Char::isISOControl)
            },
        ))
    }
