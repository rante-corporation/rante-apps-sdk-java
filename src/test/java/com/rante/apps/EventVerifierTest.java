package com.rante.apps;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertThrows;

import java.time.Clock;
import java.time.Duration;
import java.time.Instant;
import java.time.ZoneId;
import java.time.ZoneOffset;
import java.util.LinkedHashMap;
import java.util.Map;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;

class EventVerifierTest {
    private LocalEvents keys;
    private Map<String, Object> doc;
    private String appId;

    /** A clock the tests move by hand. */
    private static final class TestClock extends Clock {
        private volatile Instant now = Instant.ofEpochSecond(Instant.now().getEpochSecond());

        void advance(Duration duration) {
            now = now.plus(duration);
        }

        @Override
        public ZoneId getZone() {
            return ZoneOffset.UTC;
        }

        @Override
        public Clock withZone(ZoneId zone) {
            return this;
        }

        @Override
        public Instant instant() {
            return now;
        }
    }

    @BeforeEach
    void start() throws Exception {
        keys = new LocalEvents();
        doc = LocalEvents.loadCases();
        appId = (String) doc.get("appId");
    }

    @AfterEach
    void stop() {
        keys.close();
    }

    private RanteEventVerifier.Builder builder() {
        return RanteEventVerifier.builder(appId).jwksUrl(keys.jwksUrl);
    }

    private String token(long now, String headerKid) throws Exception {
        Map<String, Object> testCase = new LinkedHashMap<>();
        if (headerKid != null) {
            testCase.put("header", Map.of("kid", headerKid));
        }
        return keys.buildToken(doc, testCase, now);
    }

    private static void assertErr(String err, Runnable action) {
        RanteEventException error = assertThrows(RanteEventException.class, action::run);
        assertEquals(err, error.err(), error.getMessage());
    }

    private static void assertConfigurationError(Runnable action) {
        RanteAppsException error = assertThrows(RanteAppsException.class, action::run);
        assertEquals("invalid_configuration", error.code(), error.getMessage());
    }

    @Test
    void theOptionsAreChecked() {
        assertConfigurationError(() -> RanteEventVerifier.builder("contoso-app").build());
        assertConfigurationError(() -> RanteEventVerifier.builder(appId).jwksUrl("http://keys.example.com/keys").build());
        assertConfigurationError(() -> RanteEventVerifier.builder(appId).jwksUrl("/keys").build());
        assertConfigurationError(() -> RanteEventVerifier.builder(appId).issuer("").build());
        assertConfigurationError(() -> RanteEventVerifier.builder(appId).maxAge(Duration.ZERO).build());
        assertConfigurationError(() -> RanteEventVerifier.builder(appId).clockSkew(Duration.ofSeconds(-1)).build());
    }

    @Test
    void theDefaults() {
        RanteEventVerifier verifier = RanteEventVerifier.builder(appId.toUpperCase()).build();
        assertEquals(appId, verifier.appId());
        assertEquals("https://api.rante.com/api/v1/app-events/keys", verifier.jwksUrl());
        assertEquals("https://api.rante.com/app-events", verifier.issuer());
    }

    @Test
    void keysAreCachedAndAnUnknownKidRefetchesAtMostEvery30Seconds() throws Exception {
        TestClock clock = new TestClock();
        RanteEventVerifier verifier = builder().clock(clock).build();
        for (int i = 0; i < 3; i++) {
            verifier.verify(token(clock.instant().getEpochSecond(), null));
        }
        assertEquals(1, keys.count.get());

        Runnable unknownKid = () -> assertErr("invalid_key", () -> {
            try {
                verifier.verify(token(clock.instant().getEpochSecond(), "key-unknown"));
            } catch (RanteEventException e) {
                throw e;
            } catch (Exception e) {
                throw new IllegalStateException(e);
            }
        });
        unknownKid.run();
        clock.advance(Duration.ofSeconds(29));
        unknownKid.run();
        assertEquals(1, keys.count.get(), "less than 30 seconds after the last fetch");
        clock.advance(Duration.ofSeconds(1));
        unknownKid.run();
        assertEquals(2, keys.count.get());
        unknownKid.run();
        assertEquals(2, keys.count.get());
        clock.advance(Duration.ofSeconds(599));
        verifier.verify(token(clock.instant().getEpochSecond(), null));
        assertEquals(2, keys.count.get(), "the keys are 599 seconds old");
        clock.advance(Duration.ofSeconds(1));
        verifier.verify(token(clock.instant().getEpochSecond(), null));
        assertEquals(3, keys.count.get(), "10 minutes old: fetched again");
    }

    @Test
    void aKeySourceFailureIsInvalidKeyAndTheNextCallFetchesAgain() throws Exception {
        RanteEventVerifier verifier = builder().build();
        String t = token(Instant.now().getEpochSecond(), null);
        keys.mode = "error";
        RanteEventException error = assertThrows(RanteEventException.class, () -> verifier.verify(t));
        assertEquals("invalid_key", error.err());
        assertEquals(400, error.status());
        assertEquals(Map.of("err", "invalid_key", "description", error.getMessage()), error.body());
        keys.mode = "not-json";
        assertErr("invalid_key", () -> verifier.verify(t));
        keys.mode = "ok";
        assertEquals("app.uninstalled", verifier.verify(t).type());
        assertEquals(3, keys.count.get());
    }

    @Test
    void theEventFields() throws Exception {
        long now = Instant.now().getEpochSecond();
        Map<String, Object> testCase = new LinkedHashMap<>();
        testCase.put("claims", Map.of("tid", ((String) doc.get("tenantId")).toUpperCase()));
        RanteAppEvent event = builder().build().verify(keys.buildToken(doc, testCase, now));
        assertEquals("6f1c2b8e-3d4a-4c5b-9e6f-7a8b9c0d1e2f", event.id());
        assertEquals(doc.get("tenantId"), event.tenantId());
        assertEquals(48213L, event.sequence());
        assertEquals(Instant.ofEpochSecond(now), event.issuedAt());
        assertEquals(Instant.ofEpochSecond(now - 5), event.occurredAt());
        assertEquals(Map.of("purgeAfter", "2027-01-29T13:34:15Z"), event.data().get("appData"));
        assertThrows(UnsupportedOperationException.class, () -> event.data().put("x", "y"));
    }

    @Test
    void challengeResponseAnswersOnlyTheVerifyEvent() throws Exception {
        RanteEventVerifier verifier = builder().build();
        RanteAppEvent event = verifier.verify(token(Instant.now().getEpochSecond(), null));
        assertThrows(IllegalArgumentException.class, () -> RanteEventVerifier.challengeResponse(event));
        Map<String, Object> claims = new LinkedHashMap<>();
        claims.put("seq", 0);
        claims.put("events", Map.of("urn:rante:app-events:app.events.verify", Map.of()));
        Map<String, Object> testCase = new LinkedHashMap<>();
        testCase.put("claims", claims);
        RanteAppEvent empty = verifier.verify(keys.buildToken(doc, testCase, Instant.now().getEpochSecond()));
        assertErr("invalid_request", () -> RanteEventVerifier.challengeResponse(empty));
    }

    @Test
    void theTokenVerifierRefusesLifecycleEvents() throws Exception {
        try (LocalLogin login = new LocalLogin()) {
            Map<String, Object> tokens = LocalLogin.loadCases();
            RanteAppTokenVerifier verifier = RanteAppTokenVerifier.builder((String) tokens.get("clientId")).authority(login.origin).build();
            for (String typ : new String[] {"secevent+jwt", "application/secevent+jwt", "SecEvent+JWT", "APPLICATION/SECEVENT+JWT"}) {
                Map<String, Object> testCase = new LinkedHashMap<>();
                testCase.put("header", Map.of("typ", typ));
                String t = login.buildToken(tokens, testCase, Instant.now().getEpochSecond());
                RanteAppsException error = assertThrows(RanteAppsException.class, () -> verifier.verify(t), typ);
                assertEquals("invalid_token", error.code(), typ);
            }
            for (String typ : new String[] {"JWT", "at+jwt", "secevent"}) {
                Map<String, Object> testCase = new LinkedHashMap<>();
                testCase.put("header", Map.of("typ", typ));
                String t = login.buildToken(tokens, testCase, Instant.now().getEpochSecond());
                assertEquals(tokens.get("tenantId"), verifier.verify(t).tenantId(), typ);
            }
        }
    }
}
