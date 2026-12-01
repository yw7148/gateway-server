package me.youngwon.gateway

import java.nio.charset.StandardCharsets.UTF_8
import java.security.Principal
import org.springframework.cloud.gateway.filter.GatewayFilterChain
import org.springframework.cloud.gateway.filter.GlobalFilter
import org.springframework.cloud.gateway.route.Route
import org.springframework.cloud.gateway.support.ServerWebExchangeUtils.GATEWAY_ROUTE_ATTR
import org.springframework.core.annotation.Order
import org.springframework.security.oauth2.server.resource.authentication.JwtAuthenticationToken
import org.springframework.stereotype.Component
import org.springframework.web.server.ServerWebExchange
import org.springframework.web.util.UriUtils
import reactor.core.publisher.Mono

@Component
@Order(0)
class PortfolioIdentityFilter : GlobalFilter {
    override fun filter(exchange: ServerWebExchange, chain: GatewayFilterChain): Mono<Void> {
        if (exchange.getAttribute<Route>(GATEWAY_ROUTE_ATTR)?.id != "portfolio-api") {
            return chain.filter(exchange)
        }

        return exchange.getPrincipal<Principal>()
            .ofType(JwtAuthenticationToken::class.java)
            .map { authentication -> UriUtils.encode(authentication.token.subject, UTF_8) }
            .defaultIfEmpty("")
            .flatMap { userId ->
                val request = exchange.request.mutate().headers { headers ->
                    headers.remove(USER_ID_HEADER)
                    if (userId.isNotEmpty()) {
                        headers.set(USER_ID_HEADER, userId)
                    }
                }.build()
                chain.filter(exchange.mutate().request(request).build())
            }
    }

    companion object {
        private const val USER_ID_HEADER = "X-User-Id"
    }
}
