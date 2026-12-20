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
import java.net.URI
import java.time.Instant
import java.util.Date
import java.util.concurrent.atomic.AtomicReference
import org.assertj.core.api.Assertions.assertThat
import org.assertj.core.api.Assertions.assertThatThrownBy
import org.junit.jupiter.api.AfterAll
import org.junit.jupiter.api.BeforeEach
import org.junit.jupiter.api.Test
import org.junit.jupiter.params.ParameterizedTest
import org.junit.jupiter.params.provider.CsvSource
import org.springframework.boot.test.context.SpringBootTest
import org.springframework.boot.test.web.server.LocalServerPort
import org.springframework.http.HttpHeaders
import org.springframework.http.HttpMethod
import org.springframework.http.MediaType
import org.springframework.test.context.DynamicPropertyRegistry
import org.springframework.test.context.DynamicPropertySource
import org.springframework.test.json.JsonCompareMode
import org.springframework.test.web.reactive.server.WebTestClient

@SpringBootTest(webEnvironment = SpringBootTest.WebEnvironment.RANDOM_PORT)
class DevhubGatewayTests(@param:LocalServerPort private val port: Int) {
    private val client = WebTestClient.bindToServer().baseUrl("http://127.0.0.1:$port")
        .defaultHeader(HttpHeaders.HOST, "$DEVHUB_HOST:$port")
        .build()

    @BeforeEach
    fun reset() {
        devhubRequest.set(null)
        portfolioRequest.set(null)
    }

    @Test
    fun `anonymous health is public and strips identity headers`() {
        client.get().uri("/healthz")
            .header(HttpHeaders.AUTHORIZATION, "Bearer ignored")
            .header("X-User-Id", OWNER)
            .header(MCP_SUBJECT_HEADER, OWNER)
            .header(MCP_SCOPES_HEADER, MCP_ALL_SCOPES)
            .exchange().expectStatus().isOk
            .expectBody().json("[]")
        assertThat(devhubRequest.get()).isEqualTo(Request("GET", "/healthz"))
    }

    @Test
    fun `Ethos is closed for an unapproved DevHub origin even with valid service credentials`() {
        client.post().uri(EthosRewriteGateway.PUBLIC_PATH)
            .header(HttpHeaders.HOST, DEVHUB_HOST)
            .headers { it.setBearerAuth("a".repeat(64)) }
            .exchange().expectStatus().isNotFound
            .expectHeader().valueEquals(HttpHeaders.CACHE_CONTROL, "no-store")
        assertThat(devhubRequest.get()).isNull()
        client.get().uri("/healthz").exchange().expectStatus().isOk
        assertThat(devhubRequest.get()).isEqualTo(Request("GET", "/healthz"))
    }

    @Test
    fun `unset Serendipity signing key blocks all generator traffic without disabling DevHub routes`() {
        client.post().uri(SERENDIPITY_PATH).header(HttpHeaders.ORIGIN, ORIGIN)
            .header(SERENDIPITY_CLIENT_HEADER, "1".repeat(64))
            .header(SERENDIPITY_IP_HEADER, "2".repeat(64))
            .header("CF-Connecting-IP", "203.0.113.8")
            .contentType(MediaType.APPLICATION_JSON).bodyValue("""{"keywords":["leaves","paper","glass"]}""")
            .exchange().expectStatus().isUnauthorized
            .expectHeader().doesNotExist(HttpHeaders.ACCESS_CONTROL_ALLOW_CREDENTIALS)
        assertThat(devhubRequest.get()).isNull()

        client.get().uri("/healthz").exchange().expectStatus().isOk
        assertThat(devhubRequest.get()).isEqualTo(Request("GET", "/healthz"))
    }

    @Test
    fun `admin can read summary and tasks and submit tasks with original paths and body`() {
        val jwt = token(subject = "google:admin", roles = listOf("USER", "ADMIN"))
        client.get().uri("/api/summary?view=short")
            .header(HttpHeaders.ORIGIN, ORIGIN).headers { it.setBearerAuth(jwt) }
            .exchange().expectStatus().isOk
            .expectBody().json("""{"recent":[{"id":42,"state":"completed"}]}""")
        assertThat(devhubRequest.get()).isEqualTo(Request("GET", "/api/summary?view=short"))

        client.get().uri("/api/tasks?q=synthetic&category=development")
            .header(HttpHeaders.ORIGIN, ORIGIN).headers { it.setBearerAuth(jwt) }
            .header("X-User-Id", "ignored")
            .header(MCP_SUBJECT_HEADER, OWNER)
            .header(MCP_SCOPES_HEADER.lowercase(), MCP_ALL_SCOPES)
            .exchange().expectStatus().isOk
            .expectHeader().valueEquals(HttpHeaders.ACCESS_CONTROL_ALLOW_ORIGIN, ORIGIN)
            .expectBody().json("""[{"id":42,"messages":[{"content":"fixture-only"}]}]""")
        assertThat(devhubRequest.get()).isEqualTo(Request("GET", "/api/tasks?q=synthetic&category=development"))

        val body = """{"task":"local fixture"}"""
        client.post().uri("/api/tasks?mode=queue").header(HttpHeaders.ORIGIN, ORIGIN)
            .headers { it.setBearerAuth(jwt) }.header("x-user-id", "ignored")
            .contentType(MediaType.APPLICATION_JSON).bodyValue(body)
            .exchange().expectStatus().isAccepted
            .expectHeader().valueEquals(HttpHeaders.ACCESS_CONTROL_ALLOW_ORIGIN, ORIGIN)
        assertThat(devhubRequest.get()).isEqualTo(Request("POST", "/api/tasks?mode=queue", body))
        assertThat(portfolioRequest.get()).isNull()
    }

    @Test
    fun `public notes are anonymous with no-store and no forwarded identity`() {
        client.get().uri("/api/public/notes")
            .header(HttpHeaders.ORIGIN, ORIGIN)
            .header(HttpHeaders.AUTHORIZATION, "Bearer ignored")
            .header("X-User-Id", OWNER)
            .header(MCP_SCOPES_HEADER, MCP_ALL_SCOPES)
            .exchange().expectStatus().isOk
            .expectHeader().valueEquals(HttpHeaders.ACCESS_CONTROL_ALLOW_ORIGIN, ORIGIN)
            .expectHeader().valueEquals(HttpHeaders.CACHE_CONTROL, "no-store")
            .expectBody().json("[]")
        assertThat(devhubRequest.get()).isEqualTo(Request("GET", "/api/public/notes"))
    }

    @Test
    fun `workshop methods are private and preflight uses the same allowlist`() {
        val id = "58d470e1-275d-4c3d-a78f-103c43f651f4"
        val methods = mapOf(
            "/api/workshop" to HttpMethod.GET,
            "/api/workshop/settings" to HttpMethod.PUT,
            "/api/workshop/notes/9223372036854775807" to HttpMethod.GET,
            "/api/workshop/notes/42/messages" to HttpMethod.POST,
            "/api/workshop/notes/42/read" to HttpMethod.PUT,
            "/api/workshop/scrums" to HttpMethod.POST,
            "/api/workshop/scrums/$id/items/42/decision" to HttpMethod.PUT,
            "/api/workshop/jobs/$id/retry" to HttpMethod.POST,
            "/api/notes/9223372036854775807/category" to HttpMethod.PUT,
            "/api/tasks/42/category" to HttpMethod.PUT,
        )
        for ((path, method) in methods) {
            devhubRequest.set(null)
            client.options().uri(path).header(HttpHeaders.ORIGIN, ORIGIN)
                .header(HttpHeaders.ACCESS_CONTROL_REQUEST_METHOD, method.name())
                .header(HttpHeaders.ACCESS_CONTROL_REQUEST_HEADERS, "authorization,content-type")
                .exchange().expectStatus().isOk
                .expectHeader().valueEquals(HttpHeaders.ACCESS_CONTROL_ALLOW_ORIGIN, ORIGIN)
            client.method(method).uri(path).exchange().expectStatus().isUnauthorized
            client.method(method).uri(path).headers { it.setBearerAuth(token()) }
                .exchange().expectStatus().isForbidden
            assertThat(devhubRequest.get()).isNull()
            client.method(method).uri(path).headers { it.setBearerAuth(token(roles = listOf("ADMIN"))) }
                .header("X-User-Id", OWNER)
                .exchange().expectStatus().is2xxSuccessful
            assertThat(devhubRequest.get()).isEqualTo(Request(method.name(), path))
        }
    }

    @ParameterizedTest
    @CsvSource("GET,/api/notes", "POST,/api/notes", "PUT,/api/notes/42", "DELETE,/api/notes/42",
        "PUT,/api/notes/42/publication", "DELETE,/api/notes/42/publication",
        "PUT,/api/tasks/42/publication", "DELETE,/api/tasks/42/publication")
    fun `admin can access new note routes with no forwarded identity`(method: String, path: String) {
        client.method(HttpMethod.valueOf(method)).uri(path)
            .headers { it.setBearerAuth(token(roles = listOf("ADMIN"))) }
            .header("X-User-Id", OWNER)
            .exchange().expectStatus().is2xxSuccessful
        assertThat(devhubRequest.get()).isEqualTo(Request(method, path))
    }

    @ParameterizedTest
    @CsvSource("/api/summary,GET", "/api/tasks,GET", "/api/tasks,POST",
        "/api/public/notes,GET", "/api/notes,POST", "/api/notes/42,PUT", "/api/notes/42,DELETE",
        "/api/tasks/42/publication,PUT", "/api/tasks/42/publication,DELETE",
        "/api/notes/42/publication,PUT", "/api/notes/42/publication,DELETE")
    fun `allowed preflight is answered locally without a bearer token`(path: String, method: String) {
        client.options().uri(path).header(HttpHeaders.ORIGIN, ORIGIN)
            .header(HttpHeaders.ACCESS_CONTROL_REQUEST_METHOD, method)
            .header(HttpHeaders.ACCESS_CONTROL_REQUEST_HEADERS, "authorization,content-type")
            .exchange().expectStatus().isOk
            .expectHeader().valueEquals(HttpHeaders.ACCESS_CONTROL_ALLOW_ORIGIN, ORIGIN)
            .expectHeader().value(HttpHeaders.ACCESS_CONTROL_ALLOW_METHODS) { assertThat(it).contains(method) }
            .expectHeader().value(HttpHeaders.ACCESS_CONTROL_ALLOW_HEADERS) { assertThat(it.lowercase()).contains("authorization", "content-type") }
        assertThat(devhubRequest.get()).isNull()
    }

    @Test
    fun `other origins methods and requested headers cannot preflight`() {
        for ((origin, method, headers) in listOf(
            Triple("https://other.youngwon.me", "POST", "authorization"),
            Triple(ORIGIN, "DELETE", "authorization"),
            Triple(ORIGIN, "GET", "x-user-id"),
        )) {
            client.options().uri("/api/tasks").header(HttpHeaders.ORIGIN, origin)
                .header(HttpHeaders.ACCESS_CONTROL_REQUEST_METHOD, method)
                .header(HttpHeaders.ACCESS_CONTROL_REQUEST_HEADERS, headers)
                .exchange().expectStatus().isForbidden
                .expectHeader().doesNotExist(HttpHeaders.ACCESS_CONTROL_ALLOW_ORIGIN)
        }
        client.get().uri("/api/summary").header(HttpHeaders.ORIGIN, "https://other.youngwon.me")
            .exchange().expectStatus().isForbidden
            .expectHeader().doesNotExist(HttpHeaders.ACCESS_CONTROL_ALLOW_ORIGIN)
        assertThat(devhubRequest.get()).isNull()
    }

    @Test
    fun `missing or invalid bearer tokens return 401 with CORS`() {
        val tokens = listOf(null, token(audience = "portfolio-api"), token(issuer = "$issuer/other"),
            token(expiry = Instant.now().minusSeconds(3)), token(expiry = null), token(subject = null),
            token(key = RSAKeyGenerator(2048).keyID(signingKey.keyID).generate()))
        for (jwt in tokens) {
            client.get().uri("/api/tasks").header(HttpHeaders.ORIGIN, ORIGIN)
                .headers { if (jwt != null) it.setBearerAuth(jwt) }
                .exchange().expectStatus().isUnauthorized
                .expectHeader().valueEquals(HttpHeaders.ACCESS_CONTROL_ALLOW_ORIGIN, ORIGIN)
        }
        assertThat(devhubRequest.get()).isNull()
    }

    @ParameterizedTest
    @CsvSource("GET,/api/summary", "GET,/api/tasks", "POST,/api/tasks",
        "GET,/api/notes", "HEAD,/api/notes", "POST,/api/notes", "PUT,/api/notes/42", "DELETE,/api/notes/42",
        "PUT,/api/notes/42/publication", "DELETE,/api/notes/42/publication",
        "PUT,/api/tasks/42/publication", "DELETE,/api/tasks/42/publication")
    fun `direct API requests require a token with central admin role`(method: String, path: String) {
        client.method(HttpMethod.valueOf(method)).uri(path)
            .exchange().expectStatus().isUnauthorized
        for (roles in listOf(listOf("USER"), emptyList(), listOf("admin"))) {
            client.method(HttpMethod.valueOf(method)).uri(path)
                .headers { it.setBearerAuth(token(roles = roles)) }
                .header("X-User-Id", OWNER)
                .exchange().expectStatus().isForbidden
        }
        assertThat(devhubRequest.get()).isNull()
    }

    @ParameterizedTest
    @CsvSource("POST,/api/summary", "PUT,/api/tasks", "GET,/api/tasks/", "GET,/api/tasks/42", "GET,/api/conversations", "GET,/api/conversations/42", "GET,/api/stream", "GET,/api/unknown", "GET,/admin-api/contacts",
        "POST,/api/public/notes", "GET,/api/public/notes/42", "GET,/api/notes/42", "GET,/api/tasks/42/publication",
        "POST,/api/workshop", "GET,/api/workshop/scrums", "GET,/api/workshop/notes/00042",
        "DELETE,/api/workshop/settings", "PUT,/api/workshop/scrums/no-uuid/items/42/decision",
        "GET,/api/workshop/notes/42/read", "POST,/api/workshop/jobs/no-uuid/retry", "GET,/api/public/workshop",
        "GET,/api/notes/42/category", "DELETE,/api/tasks/42/category", "PUT,/api/tasks/0042/category", "PUT,/api/public/notes/42/category")
    fun `unlisted requests never reach Devhub`(method: String, path: String) {
        client.method(HttpMethod.valueOf(method)).uri(path)
            .headers { it.setBearerAuth(token(roles = listOf("ADMIN"))) }
            .exchange().expectStatus().is4xxClientError
        assertThat(devhubRequest.get()).isNull()
    }

    @Test
    fun `an unrelated host never reaches Devhub`() {
        client.get().uri("/api/summary").header(HttpHeaders.HOST, "other.youngwon.me")
            .exchange().expectStatus().isNotFound
        assertThat(devhubRequest.get()).isNull()
    }

    @Test
    fun `MCP discovery is public and forwards no identity`() {
        for (method in listOf(HttpMethod.GET, HttpMethod.HEAD)) {
            val response = client.method(method).uri(MCP_METADATA_PATH)
                .header(HttpHeaders.AUTHORIZATION, "Bearer ignored")
                .header("X-User-Id", OWNER).header(MCP_SUBJECT_HEADER, OWNER)
                .header(MCP_SCOPES_HEADER, MCP_ALL_SCOPES)
                .exchange().expectStatus().isOk
                .expectHeader().contentType(MediaType.APPLICATION_JSON)
            if (method == HttpMethod.GET) {
                response.expectBody().jsonPath("$.resource").isEqualTo(MCP_RESOURCE)
                    .jsonPath("$.scopes_supported").value<List<String>> {
                        assertThat(it).containsExactlyInAnyOrder(MCP_READ_SCOPE, MCP_WRITE_SCOPE, MCP_PUBLISH_SCOPE)
                    }
            } else response.expectBody().isEmpty
            assertThat(devhubRequest.get()).isEqualTo(Request(method.name(), MCP_METADATA_PATH))
        }
    }

    @Test
    fun `MCP requires a valid token intended exclusively for the MCP resource`() {
        client.post().uri("/mcp").header(MCP_SUBJECT_HEADER, OWNER)
            .header(MCP_SCOPES_HEADER, MCP_ALL_SCOPES)
            .exchange().expectStatus().isUnauthorized
            .expectHeader().valueEquals(HttpHeaders.WWW_AUTHENTICATE, "Bearer $MCP_DISCOVERY_CHALLENGE")

        val tokens = listOf(
            "invalid-fixture-token",
            token(roles = listOf("ADMIN"), scope = MCP_ALL_SCOPES),
            token(audience = MCP_RESOURCE, additionalAudiences = listOf("devhub-api"), roles = listOf("ADMIN"), scope = MCP_READ_SCOPE),
            token(audience = "$MCP_RESOURCE/", roles = listOf("ADMIN"), scope = MCP_READ_SCOPE),
            token(audience = MCP_RESOURCE, issuer = "$issuer/other", roles = listOf("ADMIN"), scope = MCP_READ_SCOPE),
            token(audience = MCP_RESOURCE, expiry = Instant.now().minusSeconds(3), roles = listOf("ADMIN"), scope = MCP_READ_SCOPE),
            token(audience = MCP_RESOURCE, expiry = null, roles = listOf("ADMIN"), scope = MCP_READ_SCOPE),
            token(audience = MCP_RESOURCE, roles = listOf("ADMIN"), scope = MCP_READ_SCOPE,
                key = RSAKeyGenerator(2048).keyID(signingKey.keyID).generate()),
        )
        for (jwt in tokens) {
            client.get().uri("/mcp").headers { it.setBearerAuth(jwt) }
                .exchange().expectStatus().isUnauthorized
                .expectHeader().valueEquals(HttpHeaders.WWW_AUTHENTICATE, "Bearer error=\"invalid_token\", $MCP_DISCOVERY_CHALLENGE")
        }
        assertThat(devhubRequest.get()).isNull()
    }

    @Test
    fun `MCP distinguishes missing read scope from missing personal admin authorization`() {
        for (jwt in listOf(mcpToken(subject = "google:other"), mcpToken(roles = listOf("USER")))) {
            client.post().uri("/mcp").headers { it.setBearerAuth(jwt) }
                .header(MCP_SUBJECT_HEADER, OWNER)
                .exchange().expectStatus().isForbidden
                .expectHeader().doesNotExist(HttpHeaders.WWW_AUTHENTICATE)
        }

        for (scope in listOf(null, "$MCP_WRITE_SCOPE $MCP_PUBLISH_SCOPE", "$MCP_READ_SCOPE:extra",
            "$MCP_READ_SCOPE\t$MCP_WRITE_SCOPE", listOf(MCP_READ_SCOPE))) {
            client.post().uri("/mcp").headers { it.setBearerAuth(mcpToken(scope = scope)) }
                .header(MCP_SCOPES_HEADER, MCP_ALL_SCOPES)
                .exchange().expectStatus().isForbidden
                .expectHeader().valueEquals(HttpHeaders.WWW_AUTHENTICATE, "Bearer error=\"insufficient_scope\", $MCP_CHALLENGE")
        }
        assertThat(devhubRequest.get()).isNull()
    }

    @Test
    fun `MCP forwards JSON RPC with the verified subject and read scope and preserves the upstream response`() {
        val jwt = mcpToken()
        val body = """{"jsonrpc":"2.0","method":"tools/list","id":1}"""
        client.post().uri("/mcp?fixture=1").headers { it.setBearerAuth(jwt) }
            .header(HttpHeaders.ORIGIN, MCP_ORIGIN)
            .header("X-User-Id", "ignored")
            .header(MCP_SUBJECT_HEADER.lowercase(), "google:other", OWNER)
            .header(MCP_SCOPES_HEADER.lowercase(), MCP_ALL_SCOPES, MCP_PUBLISH_SCOPE)
            .header("MCP-Protocol-Version", "2025-11-25")
            .contentType(MediaType.APPLICATION_JSON).bodyValue(body)
            .exchange().expectStatus().isOk
            .expectHeader().valueEquals(HttpHeaders.CACHE_CONTROL, "no-store")
            .expectBody().json("""{"jsonrpc":"2.0","id":1,"result":{"tools":[]}}""")
        assertThat(devhubRequest.get()).isEqualTo(Request("POST", "/mcp?fixture=1", body,
            mcpSubjects = listOf(OWNER), mcpScopes = listOf(MCP_READ_SCOPE), mcpProtocolVersion = "2025-11-25"))

        client.get().uri("/mcp").headers { it.setBearerAuth(jwt) }
            .exchange().expectStatus().isEqualTo(405)
            .expectHeader().valueEquals(HttpHeaders.ALLOW, "POST")
        assertThat(devhubRequest.get()).isEqualTo(Request("GET", "/mcp",
            mcpSubjects = listOf(OWNER), mcpScopes = listOf(MCP_READ_SCOPE)))

        devhubRequest.set(null)
        client.get().uri("/api/summary").headers { it.setBearerAuth(jwt) }
            .exchange().expectStatus().isUnauthorized
            .expectHeader().value(HttpHeaders.WWW_AUTHENTICATE) {
                assertThat(it).startsWith("Bearer error=\"invalid_token\"").doesNotContain("resource_metadata")
            }
        assertThat(devhubRequest.get()).isNull()
    }

    @Test
    fun `MCP forwards only granted scopes regardless of claim order`() {
        val scopes = mapOf(
            "$MCP_WRITE_SCOPE $MCP_READ_SCOPE unrelated $MCP_PUBLISH_SCOPE:extra" to "$MCP_READ_SCOPE $MCP_WRITE_SCOPE",
            "$MCP_PUBLISH_SCOPE $MCP_READ_SCOPE" to "$MCP_READ_SCOPE $MCP_PUBLISH_SCOPE",
            "$MCP_PUBLISH_SCOPE $MCP_WRITE_SCOPE $MCP_READ_SCOPE $MCP_WRITE_SCOPE" to MCP_ALL_SCOPES,
        )
        val body = """{"jsonrpc":"2.0","method":"tools/list","id":1}"""
        for ((claim, forwarded) in scopes) {
            client.post().uri("/mcp").headers { it.setBearerAuth(mcpToken(scope = claim)) }
                .header(MCP_SCOPES_HEADER, MCP_ALL_SCOPES)
                .contentType(MediaType.APPLICATION_JSON).bodyValue(body)
                .exchange().expectStatus().isOk
            assertThat(devhubRequest.get()).isEqualTo(Request("POST", "/mcp", body,
                mcpSubjects = listOf(OWNER), mcpScopes = listOf(forwarded)))
        }
    }

    @Test
    fun `MCP refuses an unexpected Origin and query token transport`() {
        for (origins in listOf(listOf(ORIGIN), listOf(MCP_ORIGIN, MCP_ORIGIN))) {
            client.post().uri("/mcp").header(HttpHeaders.ORIGIN, *origins.toTypedArray())
                .headers { it.setBearerAuth(mcpToken()) }
                .exchange().expectStatus().isForbidden
        }
        client.post().uri("/mcp?access_token=synthetic").headers { it.setBearerAuth(mcpToken()) }
            .exchange().expectStatus().isBadRequest
            .expectHeader().valueEquals(HttpHeaders.WWW_AUTHENTICATE, "Bearer error=\"invalid_request\", $MCP_CHALLENGE")
        assertThat(devhubRequest.get()).isNull()
    }

    @ParameterizedTest
    @CsvSource("POST,/mcp/", "DELETE,/mcp", "GET,/mcp/tools", "POST,/.well-known/oauth-protected-resource/mcp",
        "GET,/.well-known/oauth-protected-resource", "GET,/.well-known/oauth-protected-resource/mcp/")
    fun `MCP forwards only the exact allowlisted paths and methods`(method: String, path: String) {
        client.method(HttpMethod.valueOf(method)).uri(path).headers { it.setBearerAuth(mcpToken()) }
            .exchange().expectStatus().is4xxClientError
        assertThat(devhubRequest.get()).isNull()
    }

    @Test
    fun `MCP and metadata never route from another host`() {
        for (host in listOf(PORTFOLIO_HOST, "other.youngwon.me")) {
            for (path in listOf("/mcp", MCP_METADATA_PATH, SCRUM_PATH, SCRUM_METADATA_PATH)) {
                client.get().uri(path).header(HttpHeaders.HOST, host).headers { it.setBearerAuth(mcpToken()) }
                    .exchange().expectStatus().isNotFound
            }
        }
        assertThat(devhubRequest.get()).isNull()
        assertThat(portfolioRequest.get()).isNull()
    }

    @Test
    fun `scrum MCP metadata points to the separate resource and shared authorization server`() {
        for (method in listOf(HttpMethod.GET, HttpMethod.HEAD)) {
            val response = client.method(method).uri(SCRUM_METADATA_PATH)
                .header(HttpHeaders.AUTHORIZATION, "Bearer ignored")
                .header("X-User-Id", OWNER)
                .header(MCP_SUBJECT_HEADER, OWNER).header(MCP_SCOPES_HEADER, SCRUM_SCOPES)
                .exchange().expectStatus().isOk
                .expectHeader().contentType(MediaType.APPLICATION_JSON)
            if (method == HttpMethod.GET) {
                response.expectBody().json(
                    """{"resource":"$SCRUM_RESOURCE","authorization_servers":["$issuer"],"scopes_supported":["$SCRUM_READ","$SCRUM_WRITE"],"bearer_methods_supported":["header"]}""",
                    JsonCompareMode.STRICT,
                )
            } else response.expectBody().isEmpty
            assertThat(devhubRequest.get()).isEqualTo(Request(method.name(), SCRUM_METADATA_PATH))
        }
    }

    @Test
    fun `scrum MCP challenges missing credentials and invalid issuer audience expiry and signature`() {
        client.post().uri(SCRUM_PATH).header(MCP_SUBJECT_HEADER, OWNER).header(MCP_SCOPES_HEADER, SCRUM_SCOPES)
            .exchange().expectStatus().isUnauthorized
            .expectHeader().valueEquals(HttpHeaders.WWW_AUTHENTICATE, "Bearer $SCRUM_DISCOVERY_CHALLENGE")

        val tokens = listOf(
            mcpToken(),
            token(audience = MCP_RESOURCE, roles = listOf("ADMIN"), scope = SCRUM_SCOPES),
            token(roles = listOf("ADMIN"), scope = SCRUM_SCOPES),
            token(audience = SCRUM_RESOURCE, additionalAudiences = listOf(MCP_RESOURCE), roles = listOf("ADMIN"), scope = SCRUM_SCOPES),
            token(audience = "$SCRUM_RESOURCE/", roles = listOf("ADMIN"), scope = SCRUM_SCOPES),
            token(audience = SCRUM_RESOURCE, issuer = "$issuer/other", roles = listOf("ADMIN"), scope = SCRUM_READ),
            token(audience = SCRUM_RESOURCE, expiry = Instant.now().minusSeconds(3), roles = listOf("ADMIN"), scope = SCRUM_READ),
            token(audience = SCRUM_RESOURCE, expiry = null, roles = listOf("ADMIN"), scope = SCRUM_READ),
            token(audience = SCRUM_RESOURCE, subject = null, roles = listOf("ADMIN"), scope = SCRUM_READ),
            token(audience = SCRUM_RESOURCE, roles = listOf("ADMIN"), scope = SCRUM_READ,
                key = RSAKeyGenerator(2048).keyID(signingKey.keyID).generate()),
        )
        for (jwt in tokens) {
            client.post().uri(SCRUM_PATH).headers { it.setBearerAuth(jwt) }
                .exchange().expectStatus().isUnauthorized
                .expectHeader().valueEquals(HttpHeaders.WWW_AUTHENTICATE, "Bearer error=\"invalid_token\", $SCRUM_DISCOVERY_CHALLENGE")
        }
        assertThat(devhubRequest.get()).isNull()
    }

    @Test
    fun `scrum MCP requires an owner admin and dedicated space separated scopes`() {
        for (jwt in listOf(scrumToken(subject = "google:other"), scrumToken(roles = listOf("USER")))) {
            client.post().uri(SCRUM_PATH).headers { it.setBearerAuth(jwt) }
                .header(MCP_SUBJECT_HEADER, OWNER).header(MCP_SCOPES_HEADER, SCRUM_SCOPES)
                .exchange().expectStatus().isForbidden
                .expectHeader().doesNotExist(HttpHeaders.WWW_AUTHENTICATE)
        }
        for (scope in listOf(null, SCRUM_WRITE, MCP_ALL_SCOPES, "$SCRUM_SCOPES $MCP_PUBLISH_SCOPE",
            "$SCRUM_READ\t$SCRUM_WRITE", listOf(SCRUM_READ))) {
            client.post().uri(SCRUM_PATH).headers { it.setBearerAuth(scrumToken(scope = scope)) }
                .header(MCP_SCOPES_HEADER, SCRUM_SCOPES)
                .exchange().expectStatus().isForbidden
                .expectHeader().valueEquals(HttpHeaders.WWW_AUTHENTICATE, "Bearer error=\"insufficient_scope\", $SCRUM_CHALLENGE")
        }
        assertThat(devhubRequest.get()).isNull()
    }

    @Test
    fun `scrum MCP forwards only verified identity and granted scopes to the exact scrum path`() {
        val body = """{"jsonrpc":"2.0","method":"tools/list","id":1}"""
        for ((claim, forwarded) in mapOf(SCRUM_READ to SCRUM_READ, "$SCRUM_WRITE $SCRUM_READ" to SCRUM_SCOPES)) {
            client.post().uri(SCRUM_PATH).headers { it.setBearerAuth(scrumToken(scope = claim)) }
                .header(HttpHeaders.ORIGIN, MCP_ORIGIN)
                .header("X-User-Id", "ignored")
                .header(MCP_SUBJECT_HEADER.lowercase(), "google:other", OWNER)
                .header(MCP_SCOPES_HEADER.lowercase(), SCRUM_SCOPES, MCP_ALL_SCOPES)
                .header("MCP-Protocol-Version", "2025-11-25")
                .contentType(MediaType.APPLICATION_JSON).bodyValue(body)
                .exchange().expectStatus().isOk
                .expectHeader().valueEquals(HttpHeaders.CACHE_CONTROL, "no-store")
                .expectBody().json("""{"jsonrpc":"2.0","id":1,"result":{"tools":[]}}""")
            assertThat(devhubRequest.get()).isEqualTo(Request("POST", SCRUM_PATH, body,
                mcpSubjects = listOf(OWNER), mcpScopes = listOf(forwarded), mcpProtocolVersion = "2025-11-25"))
        }

        client.get().uri(SCRUM_PATH).headers { it.setBearerAuth(scrumToken()) }
            .exchange().expectStatus().isEqualTo(405)
            .expectHeader().valueEquals(HttpHeaders.ALLOW, "POST")
        assertThat(devhubRequest.get()).isEqualTo(Request("GET", SCRUM_PATH,
            mcpSubjects = listOf(OWNER), mcpScopes = listOf(SCRUM_READ)))
    }

    @Test
    fun `scrum MCP tokens cannot fall back to draft MCP or REST and mixed draft scopes are rejected`() {
        for (jwt in listOf(scrumToken(), scrumToken(scope = MCP_ALL_SCOPES))) {
            client.post().uri("/mcp").headers { it.setBearerAuth(jwt) }
                .exchange().expectStatus().isUnauthorized
                .expectHeader().valueEquals(HttpHeaders.WWW_AUTHENTICATE, "Bearer error=\"invalid_token\", $MCP_DISCOVERY_CHALLENGE")
        }
        client.post().uri("/mcp").headers { it.setBearerAuth(mcpToken(scope = "$MCP_ALL_SCOPES $SCRUM_WRITE")) }
            .exchange().expectStatus().isForbidden
            .expectHeader().valueEquals(HttpHeaders.WWW_AUTHENTICATE, "Bearer error=\"insufficient_scope\", $MCP_CHALLENGE")
        client.get().uri("/api/workshop").headers { it.setBearerAuth(scrumToken(scope = SCRUM_SCOPES)) }
            .exchange().expectStatus().isUnauthorized
            .expectHeader().value(HttpHeaders.WWW_AUTHENTICATE) { assertThat(it).doesNotContain("resource_metadata") }
        assertThat(devhubRequest.get()).isNull()
    }

    @Test
    fun `scrum MCP refuses unexpected origins and query credentials`() {
        for (origins in listOf(listOf(ORIGIN), listOf(MCP_ORIGIN, MCP_ORIGIN))) {
            client.post().uri(SCRUM_PATH).header(HttpHeaders.ORIGIN, *origins.toTypedArray())
                .headers { it.setBearerAuth(scrumToken()) }
                .exchange().expectStatus().isForbidden
        }
        client.post().uri("$SCRUM_PATH?access_token=synthetic").headers { it.setBearerAuth(scrumToken()) }
            .exchange().expectStatus().isBadRequest
            .expectHeader().valueEquals(HttpHeaders.WWW_AUTHENTICATE, "Bearer error=\"invalid_request\", $SCRUM_CHALLENGE")
        assertThat(devhubRequest.get()).isNull()
    }

    @ParameterizedTest
    @CsvSource("POST,/mcp/scrum/", "POST,/mcp/scrum/tools", "POST,/mcp/%73crum", "POST,/mcp%2Fscrum",
        "POST,/mcp//scrum", "POST,/mcp/scrum;fixture", "POST,/mcp/scrum/../scrum",
        "DELETE,/mcp/scrum", "HEAD,/mcp/scrum", "POST,/.well-known/oauth-protected-resource/mcp/scrum",
        "GET,/.well-known/oauth-protected-resource/mcp/scrum/", "GET,/.well-known/oauth-protected-resource/mcp/%73crum")
    fun `scrum MCP forwards only the exact allowlisted paths and methods`(method: String, path: String) {
        client.method(HttpMethod.valueOf(method)).uri(URI.create("http://127.0.0.1:$port$path"))
            .headers { it.setBearerAuth(scrumToken()) }
            .exchange().expectStatus().is4xxClientError
        assertThat(devhubRequest.get()).isNull()
    }

    @Test
    fun `enabled Devhub keeps Portfolio audience and ADMIN checks independent`() {
        client.get().uri("/api/v1/projects").header(HttpHeaders.HOST, PORTFOLIO_HOST)
            .exchange().expectStatus().isOk
        assertThat(portfolioRequest.get()).isEqualTo(Request("GET", "/api/v1/projects"))
        portfolioRequest.set(null)

        val path = "/admin-api/contacts"
        client.get().uri(path).header(HttpHeaders.HOST, PORTFOLIO_HOST)
            .headers { it.setBearerAuth(token(roles = listOf("ADMIN"))) }
            .exchange().expectStatus().isUnauthorized
        client.get().uri(path).header(HttpHeaders.HOST, PORTFOLIO_HOST)
            .headers { it.setBearerAuth(token(audience = "portfolio-api")) }
            .exchange().expectStatus().isForbidden
        assertThat(portfolioRequest.get()).isNull()
        client.get().uri(path).header(HttpHeaders.HOST, PORTFOLIO_HOST)
            .headers { it.setBearerAuth(token(audience = "portfolio-api", roles = listOf("ADMIN"))) }
            .exchange().expectStatus().isOk
        assertThat(portfolioRequest.get()).isEqualTo(Request("GET", path))
        assertThat(devhubRequest.get()).isNull()
    }

    private fun mcpToken(subject: String = OWNER, roles: List<String> = listOf("ADMIN"), scope: Any? = MCP_READ_SCOPE) =
        token(subject = subject, audience = MCP_RESOURCE, roles = roles, scope = scope)

    private fun scrumToken(subject: String = OWNER, roles: List<String> = listOf("ADMIN"), scope: Any? = SCRUM_READ) =
        token(subject = subject, audience = SCRUM_RESOURCE, roles = roles, scope = scope)

    private fun token(
        subject: String? = OWNER,
        audience: String = "devhub-api",
        issuer: String = Companion.issuer,
        expiry: Instant? = Instant.now().plusSeconds(300),
        roles: List<String> = listOf("USER"),
        key: RSAKey = signingKey,
        scope: Any? = null,
        additionalAudiences: List<String> = emptyList(),
    ): String {
        val claims = JWTClaimsSet.Builder().subject(subject).issuer(issuer).audience(listOf(audience) + additionalAudiences)
            .expirationTime(expiry?.let(Date::from)).claim("roles", roles).claim("scope", scope).build()
        val header = JWSHeader.Builder(JWSAlgorithm.RS256).keyID(key.keyID).type(JOSEObjectType.JWT).build()
        return SignedJWT(header, claims).apply { sign(RSASSASigner(key)) }.serialize()
    }

    private data class Request(
        val method: String, val path: String, val body: String = "",
        val hasAuthorization: Boolean = false, val userIds: List<String> = emptyList(),
        val mcpSubjects: List<String> = emptyList(), val mcpScopes: List<String> = emptyList(),
        val mcpProtocolVersion: String? = null,
    )

    companion object {
        private const val DEVHUB_HOST = "devhub-api.youngwon.me"
        private const val PORTFOLIO_HOST = "portfolio-api.youngwon.me"
        private const val OWNER = "google:fixture-owner"
        private const val ORIGIN = "https://devhub.youngwon.me"
        private const val MCP_ORIGIN = "https://$DEVHUB_HOST"
        private const val MCP_RESOURCE = "$MCP_ORIGIN/mcp"
        private const val MCP_METADATA_PATH = "/.well-known/oauth-protected-resource/mcp"
        private const val MCP_READ_SCOPE = "devhub:drafts:read"
        private const val MCP_WRITE_SCOPE = "devhub:drafts:write"
        private const val MCP_PUBLISH_SCOPE = "devhub:drafts:publish"
        private const val MCP_ALL_SCOPES = "$MCP_READ_SCOPE $MCP_WRITE_SCOPE $MCP_PUBLISH_SCOPE"
        private const val MCP_SUBJECT_HEADER = "X-Devhub-Mcp-Subject"
        private const val MCP_SCOPES_HEADER = "X-Devhub-Mcp-Scopes"
        private const val MCP_CHALLENGE = "resource_metadata=\"$MCP_ORIGIN$MCP_METADATA_PATH\", scope=\"$MCP_READ_SCOPE\""
        private const val MCP_DISCOVERY_CHALLENGE =
            "resource_metadata=\"$MCP_ORIGIN$MCP_METADATA_PATH\", scope=\"$MCP_ALL_SCOPES\""
        private const val SCRUM_PATH = "/mcp/scrum"
        private const val SCRUM_RESOURCE = "$MCP_ORIGIN$SCRUM_PATH"
        private const val SCRUM_METADATA_PATH = "/.well-known/oauth-protected-resource/mcp/scrum"
        private const val SCRUM_READ = "devhub:scrums:read"
        private const val SCRUM_WRITE = "devhub:scrums:write"
        private const val SCRUM_SCOPES = "$SCRUM_READ $SCRUM_WRITE"
        private const val SCRUM_DISCOVERY_CHALLENGE =
            "resource_metadata=\"$MCP_ORIGIN$SCRUM_METADATA_PATH\", scope=\"$SCRUM_SCOPES\""
        private const val SCRUM_CHALLENGE = "resource_metadata=\"$MCP_ORIGIN$SCRUM_METADATA_PATH\", scope=\"$SCRUM_READ\""
        private const val issuer = "https://auth.youngwon.me"
        private val signingKey = RSAKeyGenerator(2048).keyID("devhub-fixture").generate()
        private val devhubRequest = AtomicReference<Request?>()
        private val portfolioRequest = AtomicReference<Request?>()
        private val portfolio = fixture(portfolioRequest, true)
        private val devhub = fixture(devhubRequest, false)

        @JvmStatic
        @DynamicPropertySource
        fun configure(registry: DynamicPropertyRegistry) {
            registry.add("gateway.auth.issuer-uri") { issuer }
            registry.add("gateway.auth.jwk-set-uri") { "http://127.0.0.1:${portfolio.address.port}/oauth2/jwks" }
            registry.add("gateway.portfolio.base-url") { "http://127.0.0.1:${portfolio.address.port}" }
            registry.add("gateway.devhub.base-url") { "http://127.0.0.1:${devhub.address.port}" }
            registry.add("gateway.devhub.mcp-owner-subject") { OWNER }
            registry.add("gateway.devhub.serendipity-client-key") { "" }
            registry.add("gateway.devhub.ethos.service-token") { "a".repeat(64) }
            registry.add("gateway.devhub.ethos.internal-token") { "b".repeat(64) }
        }

        @JvmStatic
        @AfterAll
        fun stopFixtures() {
            devhub.stop(0)
            portfolio.stop(0)
        }

        private fun fixture(request: AtomicReference<Request?>, jwks: Boolean): HttpServer =
            HttpServer.create(InetSocketAddress("127.0.0.1", 0), 0).apply {
                if (jwks) createContext("/oauth2/jwks") { exchange -> exchange.respond(200, JWKSet(signingKey.toPublicJWK()).toString()) }
                createContext("/") { exchange ->
                    request.set(Request(exchange.requestMethod, exchange.requestURI.toString(),
                        exchange.requestBody.bufferedReader().use { it.readText() },
                        exchange.requestHeaders.containsKey(HttpHeaders.AUTHORIZATION),
                        exchange.requestHeaders.get("X-User-Id").orEmpty(),
                        exchange.requestHeaders.get(MCP_SUBJECT_HEADER).orEmpty(),
                        exchange.requestHeaders.get(MCP_SCOPES_HEADER).orEmpty(),
                        exchange.requestHeaders.getFirst("MCP-Protocol-Version")))
                    val isMcp = exchange.requestURI.path in listOf("/mcp", SCRUM_PATH)
                    if (isMcp && exchange.requestMethod == "GET") {
                        exchange.responseHeaders.set(HttpHeaders.ALLOW, "POST")
                        exchange.respond(405, "")
                        return@createContext
                    }
                    val body = when (exchange.requestURI.path) {
                        MCP_METADATA_PATH -> """{"resource":"$MCP_RESOURCE","authorization_servers":["$issuer"],"scopes_supported":["$MCP_READ_SCOPE","$MCP_WRITE_SCOPE","$MCP_PUBLISH_SCOPE"],"bearer_methods_supported":["header"]}"""
                        SCRUM_METADATA_PATH -> """{"resource":"$SCRUM_RESOURCE","authorization_servers":["$issuer"],"scopes_supported":["$SCRUM_READ","$SCRUM_WRITE"],"bearer_methods_supported":["header"]}"""
                        "/mcp", SCRUM_PATH -> """{"jsonrpc":"2.0","id":1,"result":{"tools":[]}}"""
                        "/api/summary" -> """{"recent":[{"id":42,"state":"completed"}]}"""
                        "/api/tasks" -> if (exchange.requestMethod == "GET") """[{"id":42,"messages":[{"content":"fixture-only"}]}]""" else "[]"
                        else -> "[]"
                    }
                    exchange.respond(if (exchange.requestMethod == "POST" && !isMcp) 202 else 200, body)
                }
                start()
            }

        private fun HttpExchange.respond(status: Int, body: String) {
            val bytes = body.toByteArray(Charsets.UTF_8)
            responseHeaders.set(HttpHeaders.CONTENT_TYPE, "application/json")
            responseHeaders.set(HttpHeaders.CACHE_CONTROL, "no-store")
            if (requestMethod == "HEAD" || bytes.isEmpty()) {
                sendResponseHeaders(status, -1)
                close()
            } else {
                sendResponseHeaders(status, bytes.size.toLong())
                responseBody.use { it.write(bytes) }
            }
        }
    }
}

class DevhubConfigurationTests {
    @Test
    fun `enabled configuration rejects ambiguous portfolio settings`() {
        fun config(
            host: String = "devhub-api.youngwon.me",
            audience: String = "devhub-api",
            url: String = "http://localhost:8080",
            portfolioHost: String = "portfolio-api.youngwon.me",
            owner: String = "",
        ) = DevhubConfiguration(host, url, audience, "https://devhub.youngwon.me", portfolioHost, "portfolio-api", owner)

        assertThatThrownBy { config(host = "portfolio-api.youngwon.me") }.hasMessageContaining("DEVHUB_HOST")
        assertThatThrownBy { config(portfolioHost = "*.youngwon.me") }.hasMessageContaining("DEVHUB_HOST")
        assertThatThrownBy { config(audience = "portfolio-api") }.hasMessageContaining("DEVHUB_API_AUDIENCE")
        assertThatThrownBy { config(url = "http://localhost:8080/api") }.hasMessageContaining("DEVHUB_BASE_URL")
        assertThatThrownBy { config(owner = "google: invalid") }.hasMessageContaining("DEVHUB_MCP_OWNER_SUBJECT")
        assertThatThrownBy { config(host = "other.youngwon.me", owner = "google:fixture") }.hasMessageContaining("DEVHUB_HOST")
        assertThatThrownBy { config(audience = "https://devhub-api.youngwon.me/mcp", owner = "google:fixture") }
            .hasMessageContaining("REST audiences")
        assertThatThrownBy { config(audience = "https://devhub-api.youngwon.me/mcp/scrum", owner = "google:fixture") }
            .hasMessageContaining("REST audiences")
    }
}
