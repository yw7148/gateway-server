package me.youngwon.gateway

import com.nimbusds.jose.JOSEObjectType
import com.nimbusds.jose.JWSAlgorithm
import com.nimbusds.jose.JWSHeader
import com.nimbusds.jose.crypto.RSASSASigner
import com.nimbusds.jose.jwk.JWKSet
import com.nimbusds.jose.jwk.RSAKey
import com.nimbusds.jose.jwk.gen.RSAKeyGenerator
import com.nimbusds.jwt.JWTClaimsSet
import com.nimbusds.jwt.SignedJWT
import com.sun.net.httpserver.HttpExchange
import com.sun.net.httpserver.HttpServer
import java.net.InetSocketAddress
import java.time.Instant
import java.util.Date
import java.util.concurrent.atomic.AtomicReference
import org.assertj.core.api.Assertions.assertThat
import org.junit.jupiter.api.AfterAll
import org.junit.jupiter.api.BeforeEach
import org.junit.jupiter.api.Test
import org.junit.jupiter.params.ParameterizedTest
import org.junit.jupiter.params.provider.ValueSource
import org.springframework.boot.test.context.SpringBootTest
import org.springframework.boot.test.web.server.LocalServerPort
import org.springframework.http.HttpHeaders
import org.springframework.http.MediaType
import org.springframework.test.context.DynamicPropertyRegistry
import org.springframework.test.context.DynamicPropertySource
import org.springframework.test.web.reactive.server.WebTestClient

@SpringBootTest(webEnvironment = SpringBootTest.WebEnvironment.RANDOM_PORT)
class PortfolioGatewayTests(@LocalServerPort port: Int) {
    private val client = WebTestClient.bindToServer()
        .baseUrl("http://127.0.0.1:$port")
        .defaultHeader(HttpHeaders.HOST, "$PORTFOLIO_HOST:$port")
        .build()

    @BeforeEach
    fun clearUpstreamRequest() {
        upstreamRequest.set(null)
    }

    @Test
    fun `public requests reach the portfolio API without a token`() {
        client.get().uri("$PUBLIC_PROJECTS_PATH?view=summary").exchange()
            .expectStatus().isOk
            .expectBody().json("[]")

        assertThat(upstreamRequest.get())
            .isEqualTo(UpstreamRequest("GET", "$PUBLIC_PROJECTS_PATH?view=summary", null))
    }

    @Test
    fun `the portfolio API receives no identity headers on public paths`() {
        client.get().uri(PUBLIC_PROJECTS_PATH)
            .headers { it.setBearerAuth("upstream-token") }
            .header("x-user-id", "forged-user")
            .exchange().expectStatus().isOk

        assertThat(upstreamRequest.get())
            .isEqualTo(UpstreamRequest("GET", PUBLIC_PROJECTS_PATH, null))
    }

    @Test
    fun `other portfolio API paths and methods are forwarded without registering them`() {
        val programs = "$PUBLIC_PROJECTS_PATH/1/programs"
        client.get().uri(programs).exchange().expectStatus().isOk
        assertThat(upstreamRequest.get()).isEqualTo(UpstreamRequest("GET", programs, null))

        val contacts = "/api/v1/contacts"
        val body = """{"message":"local test"}"""
        client.post().uri(contacts).contentType(MediaType.APPLICATION_JSON).bodyValue(body)
            .exchange().expectStatus().isOk
        assertThat(upstreamRequest.get()).isEqualTo(UpstreamRequest("POST", contacts, null, body))
    }

    @ParameterizedTest
    @ValueSource(strings = [ADMIN_CONTACTS_PATH, "/admin-api/v2/contacts"])
    fun `an admin request forwards only the verified identity`(path: String) {
        val token = token()

        client.get().uri(path)
            .headers { it.setBearerAuth(token) }
            .header("x-user-id", "forged-user", "another-forged-user")
            .exchange().expectStatus().isOk
            .expectBody().json("[]")

        assertThat(upstreamRequest.get())
            .isEqualTo(UpstreamRequest("GET", path, null, userIds = listOf("local-user")))
    }

    @Test
    fun `a subject with non-ASCII characters is encoded for the identity header`() {
        client.get().uri(ADMIN_CONTACTS_PATH)
            .headers { it.setBearerAuth(token(subject = "관리자")) }
            .exchange().expectStatus().isOk

        assertThat(upstreamRequest.get()?.userIds).containsExactly("%EA%B4%80%EB%A6%AC%EC%9E%90")
    }

    @Test
    fun `a missing or blank subject receives 401`() {
        expectUnauthorized(token(subject = null))
        expectUnauthorized(token(subject = " "))
    }

    @Test
    fun `forged role and user ID headers without a bearer token receive 401`() {
        client.get().uri(ADMIN_CONTACTS_PATH)
            .header("X-Auth-Roles", "ADMIN")
            .header("X-User-Id", "forged-user")
            .exchange().expectStatus().isUnauthorized
        assertThat(upstreamRequest.get()).isNull()
    }

    @Test
    fun `a token missing the admin role receives 403 even when it has an admin scope`() {
        client.get().uri(ADMIN_CONTACTS_PATH)
            .headers { it.setBearerAuth(token(roles = listOf("USER"))) }
            .exchange().expectStatus().isForbidden

        assertThat(upstreamRequest.get()).isNull()
    }

    @Test
    fun `expired tokens and tokens without expiry receive 401`() {
        expectUnauthorized(token(expiresAt = Instant.now().minusSeconds(5)))
        expectUnauthorized(token(expiresAt = null))
    }

    @Test
    fun `tokens with a wrong issuer or a wrong audience receive 401`() {
        expectUnauthorized(token(issuer = "$baseUrl/other"))
        expectUnauthorized(token(audience = "other-api"))
    }

    @Test
    fun `a token signed by a key outside the JWKS receives 401`() {
        val untrustedKey = RSAKeyGenerator(2048).keyID(signingKey.keyID).generate()
        expectUnauthorized(token(key = untrustedKey))
    }

    @Test
    fun `the entire admin namespace requires authentication for every method and version`() {
        client.get().uri("/admin-api").exchange().expectStatus().isUnauthorized
        client.head().uri(ADMIN_CONTACTS_PATH).exchange().expectStatus().isUnauthorized
        client.post().uri("$ADMIN_CONTACTS_PATH/").exchange().expectStatus().isUnauthorized
        client.delete().uri("/admin-api/v2/contacts/1").exchange().expectStatus().isUnauthorized
        assertThat(upstreamRequest.get()).isNull()
    }

    @Test
    fun `only the portfolio host and API prefix route to the portfolio service`() {
        client.get().uri(PUBLIC_PROJECTS_PATH)
            .header(HttpHeaders.HOST, "other.youngwon.me")
            .header("X-Forwarded-Host", PORTFOLIO_HOST)
            .exchange().expectStatus().isNotFound
        client.get().uri(ADMIN_CONTACTS_PATH).header(HttpHeaders.HOST, "other.youngwon.me")
            .exchange().expectStatus().isNotFound
        client.get().uri("/admin-api-extra/projects").exchange().expectStatus().isNotFound
        client.get().uri("/actuator/health").exchange().expectStatus().isNotFound
        assertThat(upstreamRequest.get()).isNull()
    }

    private fun expectUnauthorized(token: String) {
        client.get().uri(ADMIN_CONTACTS_PATH)
            .headers { it.setBearerAuth(token) }
            .exchange().expectStatus().isUnauthorized

        assertThat(upstreamRequest.get()).isNull()
    }

    private fun token(
        issuer: String = baseUrl,
        audience: String = "portfolio-api",
        roles: List<String> = listOf("ADMIN"),
        expiresAt: Instant? = Instant.now().plusSeconds(300),
        key: RSAKey = signingKey,
        subject: String? = "local-user",
    ): String {
        val claims = JWTClaimsSet.Builder()
            .issuer(issuer)
            .subject(subject)
            .audience(audience)
            .expirationTime(expiresAt?.let(Date::from))
            .claim("roles", roles)
            .claim("scope", "ADMIN")
            .build()
        val header = JWSHeader.Builder(JWSAlgorithm.RS256).keyID(key.keyID).type(JOSEObjectType.JWT).build()
        return SignedJWT(header, claims).apply { sign(RSASSASigner(key)) }.serialize()
    }

    private data class UpstreamRequest(
        val method: String,
        val uri: String,
        val authorization: String?,
        val body: String = "",
        val userIds: List<String> = emptyList(),
    )

    companion object {
        private const val PORTFOLIO_HOST = "portfolio-api.youngwon.me"
        private const val PUBLIC_PROJECTS_PATH = "/api/v1/projects"
        private const val ADMIN_CONTACTS_PATH = "/admin-api/contacts"
        private val signingKey = RSAKeyGenerator(2048).keyID("local-test").generate()
        private val upstreamRequest = AtomicReference<UpstreamRequest?>()
        private val fixture = HttpServer.create(InetSocketAddress("127.0.0.1", 0), 0).apply {
            createContext("/oauth2/jwks") { exchange ->
                exchange.respond(JWKSet(signingKey.toPublicJWK()).toString())
            }
            createContext("/") { exchange ->
                upstreamRequest.set(UpstreamRequest(
                    exchange.requestMethod,
                    exchange.requestURI.toString(),
                    exchange.requestHeaders.getFirst(HttpHeaders.AUTHORIZATION),
                    exchange.requestBody.bufferedReader().use { it.readText() },
                    exchange.requestHeaders.get("X-User-Id").orEmpty(),
                ))
                exchange.respond("[]")
            }
            start()
        }
        private val baseUrl = "http://127.0.0.1:${fixture.address.port}"

        @JvmStatic
        @DynamicPropertySource
        fun configureGateway(registry: DynamicPropertyRegistry) {
            registry.add("gateway.auth.issuer-uri") { baseUrl }
            registry.add("gateway.auth.audience") { "portfolio-api" }
            registry.add("gateway.portfolio.base-url") { baseUrl }
        }

        @JvmStatic
        @AfterAll
        fun stopFixture() {
            fixture.stop(0)
        }

        private fun HttpExchange.respond(body: String) {
            val bytes = body.toByteArray(Charsets.UTF_8)
            responseHeaders.set(HttpHeaders.CONTENT_TYPE, "application/json")
            sendResponseHeaders(200, bytes.size.toLong())
            responseBody.use { it.write(bytes) }
        }
    }
}
