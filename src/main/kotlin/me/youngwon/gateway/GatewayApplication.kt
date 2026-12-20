package me.youngwon.gateway

import org.springframework.boot.autoconfigure.SpringBootApplication
import org.springframework.boot.runApplication

@SpringBootApplication
class GatewayApplication

fun main(args: Array<String>) {
    if (serendipityRole(System.getenv("SERENDIPITY_MTLS_ROLE")) == SerendipityRole.RELAY) {
        require(args.isEmpty()) { "The Serendipity relay does not accept application arguments." }
        val listener = startSerendipityRelay()
        val shutdown = Thread(listener::close, "serendipity-relay-shutdown")
        Runtime.getRuntime().addShutdownHook(shutdown)
        listener.awaitShutdown()
    } else {
        runApplication<GatewayApplication>(*args)
    }
}
