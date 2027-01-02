package com.rante.apps;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertThrows;

import java.time.Duration;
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
 * Runs conformance/events.json (a copy of rante-apps-sdk/conformance/events.json): the lifecycle event cases every
 * Rante Apps server SDK passes, in every language.
 */
class EventConformanceTest {
    private static final Map<String, Function<RanteAppEvent, Object>> FIELDS = Map.of(
            "id", RanteAppEvent::id,
            "type", RanteAppEvent::type,
            "tenantId", RanteAppEvent::tenantId,
            "sequence", RanteAppEvent::sequence,
            "occurredAt", event -> event.occurredAt().getEpochSecond(),
            "data", RanteAppEvent::data);

    private static LocalEvents keys;
    private static Map<String, Object> doc;
    private static RanteEventVerifier shared;

    @BeforeAll
    static void start() throws Exception {
        keys = new LocalEvents();
        doc = LocalEvents.loadCases();
        shared = RanteEventVerifier.builder((String) doc.get("appId")).jwksUrl(keys.jwksUrl).issuer((String) doc.get("issuer")).build();
    }

    @AfterAll
    static void stop() {
        keys.close();
    }

    @TestFactory
    @SuppressWarnings("unchecked")
    Stream<DynamicTest> cases() throws Exception {
        List<Map<String, Object>> cases = (List<Map<String, Object>>) LocalEvents.loadCases().get("cases");
        return cases.stream().map(testCase -> DynamicTest.dynamicTest((String) testCase.get("name"), () -> {
            long now = Instant.now().getEpochSecond();
            RanteEventVerifier verifier = shared;
            if (testCase.get("options") instanceof Map<?, ?> rawOptions) {
                Map<String, Object> options = (Map<String, Object>) keys.resolve(doc, rawOptions, now);
                String appId = options.get("appId") instanceof String a ? a : (String) doc.get("appId");
                String issuer = options.get("issuer") instanceof String i ? i : (String) doc.get("issuer");
                RanteEventVerifier.Builder builder = RanteEventVerifier.builder(appId).jwksUrl(keys.jwksUrl).issuer(issuer);
                if (options.get("maxAgeSeconds") instanceof Number maxAge) {
                    builder.maxAge(Duration.ofSeconds(maxAge.longValue()));
                }
                if (options.get("clockSkewSeconds") instanceof Number skew) {
                    builder.clockSkew(Duration.ofSeconds(skew.longValue()));
                }
                verifier = builder.build();
            }
            String token = keys.buildToken(doc, testCase, now);
            Object expect = testCase.get("expect");
            if (expect == null) {
                RanteAppEvent event = verifier.verify(token);
                if (testCase.get("event") instanceof Map<?, ?> expected) {
                    for (Map.Entry<String, Object> e : ((Map<String, Object>) keys.resolve(doc, expected, now)).entrySet()) {
                        if (!"issuedAt".equals(e.getKey())) { // not compared
                            assertEquals(e.getValue(), FIELDS.get(e.getKey()).apply(event), e.getKey());
                        }
                    }
                }
                if (testCase.get("challengeResponse") instanceof Map<?, ?> answer) {
                    assertEquals(keys.resolve(doc, answer, now), RanteEventVerifier.challengeResponse(event));
                }
            } else {
                RanteEventVerifier v = verifier;
                RanteEventException error = assertThrows(RanteEventException.class, () -> v.verify(token));
                assertEquals(expect, error.err(), () -> "got " + error.err() + ": " + error.getMessage());
            }
        }));
    }
}
