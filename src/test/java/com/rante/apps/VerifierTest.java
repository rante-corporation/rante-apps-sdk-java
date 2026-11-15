package com.rante.apps;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.net.ServerSocket;
import java.time.Duration;
import java.time.Instant;
import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;
import java.util.concurrent.Future;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;

class VerifierTest {
    private LocalLogin login;
    private Map<String, Object> doc;
    private String clientId;

    @BeforeEach
    void start() throws Exception {
        login = new LocalLogin();
        doc = LocalLogin.loadCases();
        clientId = (String) doc.get("clientId");
    }

    @AfterEach
    void stop() {
        login.close();
    }

    private RanteAppTokenVerifier.Builder builder() {
        return RanteAppTokenVerifier.builder(clientId).authority(login.origin);
    }

    private String token(Map<String, Object> claims, String sign) throws Exception {
        Map<String, Object> testCase = new LinkedHashMap<>();
        if (claims != null) {
            testCase.put("claims", claims);
        }
        if (sign != null) {
            testCase.put("sign", sign);
        }
        return login.buildToken(doc, testCase, Instant.now().getEpochSecond());
    }

    private static void assertCode(String code, Runnable action) {
        RanteAppsException error = assertThrows(RanteAppsException.class, action::run);
        assertEquals(code, error.code(), error.getMessage());
    }

    @Test
    void theOptionsAreChecked() {
        assertCode("invalid_configuration", () -> RanteAppTokenVerifier.builder("contoso-app").build());
        assertCode("invalid_configuration", () -> RanteAppTokenVerifier.builder(clientId).authority("http://login.example.com").build());
        assertCode("invalid_configuration", () -> RanteAppTokenVerifier.builder(clientId).authority("https://login.example.com/tenant").build());
        assertCode("invalid_configuration", () -> RanteAppTokenVerifier.builder(clientId).algorithms(List.of("HS256")).build());
        assertCode("invalid_configuration", () -> RanteAppTokenVerifier.builder(clientId).algorithms(List.of()).build());
        assertCode("invalid_configuration", () -> RanteAppTokenVerifier.builder(clientId).tenants(List.of("contoso")).build());
        assertCode("invalid_configuration", () -> RanteAppTokenVerifier.builder(clientId).clockSkew(Duration.ofSeconds(-1)).build());
        assertCode("invalid_configuration", () -> RanteAppTokenVerifier.builder(clientId).requiredScopes(List.of("two words")).build());
    }

    @Test
    void defaultsAreNormalized() {
        assertEquals(clientId, RanteAppTokenVerifier.builder(clientId.toUpperCase()).build().clientId());
        assertEquals("https://login.rante.com", RanteAppTokenVerifier.builder(clientId).build().authority());
        assertEquals("http://localhost:8080", RanteAppTokenVerifier.builder(clientId).authority("http://localhost:8080/").build().authority());
        assertEquals("frame-ancestors https://portal.rante.com", RanteApps.FRAME_ANCESTORS);
    }

    @Test
    void bearerTokensAreRead() {
        assertEquals("abc.def.ghi", BearerToken.fromAuthorizationHeader("Bearer abc.def.ghi"));
        assertEquals("abc.def-_~+/=", BearerToken.fromAuthorizationHeader("bearer   abc.def-_~+/="));
        for (String value : new String[] {null, "", "Basic dXNlcjpwYXNz", "Bearer", "Bearer a b", "Bearer a,b"}) {
            assertNull(BearerToken.fromAuthorizationHeader(value), String.valueOf(value));
        }
    }

    @Test
    void errorsCarryStatusAndWwwAuthenticate() {
        assertEquals("Bearer", new RanteAppsException("missing_token", "x").wwwAuthenticate());
        assertEquals("Bearer error=\"invalid_token\", error_description=\"The 'token' expired.\"",
                new RanteAppsException("token_expired", "The \"token\" expired.").wwwAuthenticate());
        RanteAppsException scope = new RanteAppsException("insufficient_scope", "x", List.of("user.read", "auth.token"), null);
        assertEquals(403, scope.status());
        assertEquals("Bearer error=\"insufficient_scope\", scope=\"user.read auth.token\"", scope.wwwAuthenticate());
        assertNull(new RanteAppsException("tenant_not_allowed", "x").wwwAuthenticate());
        assertEquals(503, new RanteAppsException("network_error", "x").status());
    }

    @Test
    void theConfigurationAndKeysAreFetchedOnce() throws Exception {
        RanteAppTokenVerifier verifier = builder().build();
        ExecutorService pool = Executors.newFixedThreadPool(4);
        try {
            List<Future<RanteAppPrincipal>> results = new ArrayList<>();
            for (int i = 0; i < 8; i++) {
                String t = token(null, null);
                results.add(pool.submit(() -> verifier.verify(t)));
            }
            for (Future<RanteAppPrincipal> f : results) {
                assertEquals(doc.get("tenantId"), f.get().tenantId());
            }
        } finally {
            pool.shutdown();
        }
        assertEquals(1, login.discoveryCount.get());
        assertEquals(1, login.jwksCount.get());
    }

    @Test
    void anUnknownKidDoesNotRefetchDuringTheCooldown() throws Exception {
        RanteAppTokenVerifier verifier = builder().build();
        verifier.verify(token(null, null));
        Map<String, Object> testCase = new LinkedHashMap<>();
        testCase.put("header", Map.of("kid", "made-up"));
        for (int i = 0; i < 3; i++) {
            String t = login.buildToken(doc, testCase, Instant.now().getEpochSecond());
            assertCode("invalid_token", () -> verifier.verify(t));
        }
        assertEquals(1, login.jwksCount.get());
    }

    @Test
    void aNewKeyIsPickedUp() throws Exception {
        RanteAppTokenVerifier verifier = builder().jwksCooldown(Duration.ZERO).build();
        verifier.verify(token(null, null));
        login.publishSecondKey();
        assertEquals(doc.get("tenantId"), verifier.verify(token(null, "key-2")).tenantId());
        assertEquals(2, login.jwksCount.get());
    }

    @Test
    void es256IsAcceptedWhenAllowed() throws Exception {
        RanteAppTokenVerifier verifier = builder().algorithms(List.of("RS256", "ES256")).build();
        assertEquals(doc.get("userId"), verifier.verify(token(null, "es256")).userId());
    }

    @Test
    void thePrincipalCarriesTheClaims() throws Exception {
        Map<String, Object> claims = new LinkedHashMap<>();
        claims.put("roles", List.of("Reader", 7));
        claims.put("email", "ada@example.com");
        RanteAppPrincipal p = builder().build().verify(token(claims, null));
        assertEquals(clientId, p.appId());
        assertEquals(List.of("Reader"), p.roles());
        assertEquals("ada@example.com", p.email());
        assertTrue(p.expiresAt().isAfter(Instant.now()));
        assertEquals("2.0", p.claims().get("ver"));
        assertThrows(UnsupportedOperationException.class, () -> p.claims().put("ver", "x"));
    }

    @Test
    void discoveryProblemsAreReported() throws Exception {
        String t = token(null, null);
        login.mode = "not-found";
        assertCode("discovery_failed", () -> builder().build().verify(t));
        login.mode = "other-issuer";
        assertCode("discovery_failed", () -> builder().build().verify(t));
        int closedPort;
        try (ServerSocket socket = new ServerSocket(0)) {
            closedPort = socket.getLocalPort();
        }
        String down = "http://127.0.0.1:" + closedPort;
        assertCode("network_error", () -> RanteAppTokenVerifier.builder(clientId).authority(down).build().verify(t));
    }

    @Test
    void aFailedFetchIsRetried() throws Exception {
        RanteAppTokenVerifier verifier = builder().build();
        String t = token(null, null);
        login.mode = "not-found";
        assertCode("discovery_failed", () -> verifier.verify(t));
        login.mode = "ok";
        assertEquals(doc.get("tenantId"), verifier.verify(token(null, null)).tenantId());
    }
}
