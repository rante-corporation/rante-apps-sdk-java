package com.rante.apps;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertThrows;

import java.time.Instant;
import java.util.List;
import java.util.Map;
import java.util.function.Function;
import java.util.stream.Stream;
import org.junit.jupiter.api.AfterAll;
import org.junit.jupiter.api.BeforeAll;
import org.junit.jupiter.api.DynamicTest;
import org.junit.jupiter.api.TestFactory;

/**
 * Runs conformance/tokens.json (a copy of rante-apps-sdk/conformance/tokens.json): the cases every Rante Apps server
 * SDK passes, in every language.
 */
class ConformanceTest {
    private static final Map<String, Function<RanteAppPrincipal, Object>> FIELDS = Map.of(
            "userId", RanteAppPrincipal::userId,
            "tenantId", RanteAppPrincipal::tenantId,
            "subject", RanteAppPrincipal::subject,
            "name", RanteAppPrincipal::name,
            "username", RanteAppPrincipal::username,
            "authorizedParty", RanteAppPrincipal::authorizedParty,
            "scopes", RanteAppPrincipal::scopes);

    private static LocalLogin login;
    private static Map<String, Object> doc;
    private static RanteAppTokenVerifier shared;

    @BeforeAll
    static void start() throws Exception {
        login = new LocalLogin();
        doc = LocalLogin.loadCases();
        shared = RanteAppTokenVerifier.builder((String) doc.get("clientId")).authority(login.origin).build();
    }

    @AfterAll
    static void stop() {
        login.close();
    }

    @TestFactory
    @SuppressWarnings("unchecked")
    Stream<DynamicTest> cases() throws Exception {
        List<Map<String, Object>> cases = (List<Map<String, Object>>) LocalLogin.loadCases().get("cases");
        return cases.stream().map(testCase -> DynamicTest.dynamicTest((String) testCase.get("name"), () -> {
            long now = Instant.now().getEpochSecond();
            RanteAppTokenVerifier verifier = shared;
            if (testCase.get("options") instanceof Map<?, ?> rawOptions) {
                Map<String, Object> options = (Map<String, Object>) login.resolve(doc, rawOptions, now);
                RanteAppTokenVerifier.Builder builder = RanteAppTokenVerifier.builder((String) doc.get("clientId")).authority(login.origin);
                if (options.get("tenants") instanceof List<?> tenants) {
                    builder.tenants((List<String>) tenants);
                }
                if (options.get("requiredScopes") instanceof List<?> scopes) {
                    builder.requiredScopes((List<String>) scopes);
                }
                verifier = builder.build();
            }
            String token = login.buildToken(doc, testCase, now);
            Object expect = testCase.get("expect");
            if (expect == null) {
                RanteAppPrincipal principal = verifier.verify(token);
                if (testCase.get("principal") instanceof Map<?, ?> expected) {
                    for (Map.Entry<String, Object> e : ((Map<String, Object>) login.resolve(doc, expected, now)).entrySet()) {
                        assertEquals(e.getValue(), FIELDS.get(e.getKey()).apply(principal), e.getKey());
                    }
                }
            } else {
                RanteAppTokenVerifier v = verifier;
                RanteAppsException error = assertThrows(RanteAppsException.class, () -> v.verify(token));
                assertEquals(expect, error.code(), () -> "got " + error.code() + ": " + error.getMessage());
            }
        }));
    }
}
