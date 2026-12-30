package com.rante.apps;

import com.nimbusds.jose.util.JSONObjectUtils;

import java.io.IOException;
import java.math.BigInteger;
import java.net.URI;
import java.net.http.HttpClient;
import java.net.http.HttpRequest;
import java.net.http.HttpResponse;
import java.nio.ByteBuffer;
import java.nio.charset.CharacterCodingException;
import java.nio.charset.CodingErrorAction;
import java.nio.charset.StandardCharsets;
import java.security.AlgorithmParameters;
import java.security.GeneralSecurityException;
import java.security.KeyFactory;
import java.security.Signature;
import java.security.interfaces.ECPublicKey;
import java.security.spec.ECFieldFp;
import java.security.spec.ECGenParameterSpec;
import java.security.spec.ECParameterSpec;
import java.security.spec.ECPoint;
import java.security.spec.ECPublicKeySpec;
import java.security.spec.EllipticCurve;
import java.text.ParseException;
import java.time.Clock;
import java.time.Duration;
import java.time.Instant;
import java.util.Arrays;
import java.util.Base64;
import java.util.Collections;
import java.util.HashMap;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Set;
import java.util.regex.Pattern;

/**
 * Checks the lifecycle events Rante sends to one app's event endpoint: Security Event Tokens (RFC 8417) signed with
 * ES256, delivered as in RFC 8935, as described in docs/events.md of github.com/rante-corporation/rante-apps-sdk.
 * Create one per app and reuse it: it caches Rante's event signing keys (10 minutes; an unknown kid fetches them again
 * at most once every 30 seconds). Thread-safe.
 */
public final class RanteEventVerifier {
    private static final Pattern GUID = Pattern.compile("^[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}$");
    private static final Pattern JWS_SHAPE = Pattern.compile("^[A-Za-z0-9_-]+\\.[A-Za-z0-9_-]+\\.[A-Za-z0-9_-]*$");
    private static final List<String> FORBIDDEN_HEADERS = List.of("jku", "x5u", "jwk", "x5c", "crit", "zip");
    private static final Set<String> LOCAL_HOSTS = Set.of("localhost", "127.0.0.1", "[::1]", "::1");
    private static final Duration KEYS_MAX_AGE = Duration.ofMinutes(10);
    private static final Duration KEYS_COOLDOWN = Duration.ofSeconds(30);
    private static final long MAX_SEQUENCE = 9007199254740991L;
    private static final long MAX_TIME = 253402300799L; // 9999-12-31T23:59:59Z
    private static final ECParameterSpec P256 = p256();

    private final String appId;
    private final URI jwksUrl;
    private final String issuer;
    private final long maxAgeSeconds;
    private final long clockSkewSeconds;
    private final Duration timeout;
    private final HttpClient http;
    private final Clock clock;
    private final Object lock = new Object();
    private Map<String, ECPublicKey> keys = Map.of();
    private Instant keysFetchedAt;
    private Instant keysTriedAt;

    private RanteEventVerifier(Builder b) {
        if (b.appId == null || !GUID.matcher(b.appId).matches()) {
            throw config("appId must be your app's Application (client) ID, a GUID.");
        }
        this.appId = b.appId.toLowerCase(Locale.ROOT);
        URI url;
        try {
            url = b.jwksUrl == null ? null : URI.create(b.jwksUrl);
        } catch (IllegalArgumentException e) {
            url = null;
        }
        if (url == null || url.getScheme() == null || url.getHost() == null || !("https".equalsIgnoreCase(url.getScheme())
                || ("http".equalsIgnoreCase(url.getScheme()) && LOCAL_HOSTS.contains(url.getHost().toLowerCase(Locale.ROOT))))) {
            throw config("jwksUrl must be an https URL (http is accepted only for localhost, for tests).");
        }
        this.jwksUrl = url;
        if (b.issuer == null || b.issuer.isEmpty()) {
            throw config("issuer must not be empty.");
        }
        this.issuer = b.issuer;
        if (b.maxAge == null || b.maxAge.compareTo(Duration.ofSeconds(1)) < 0 || b.maxAge.compareTo(Duration.ofDays(1)) > 0) {
            throw config("maxAge must be between 1 second and 1 day.");
        }
        this.maxAgeSeconds = b.maxAge.getSeconds();
        if (b.clockSkew == null || b.clockSkew.isNegative() || b.clockSkew.compareTo(Duration.ofMinutes(10)) > 0) {
            throw config("clockSkew must be between 0 and 10 minutes.");
        }
        this.clockSkewSeconds = b.clockSkew.getSeconds();
        if (b.timeout == null || b.timeout.isNegative() || b.timeout.isZero()) {
            throw config("timeout must be positive.");
        }
        this.timeout = b.timeout;
        if (b.clock == null) {
            throw config("clock must not be null.");
        }
        this.clock = b.clock;
        this.http = b.httpClient != null ? b.httpClient
                : HttpClient.newBuilder().connectTimeout(timeout).followRedirects(HttpClient.Redirect.NEVER).build();
    }

    /**
     * Starts building a verifier.
     *
     * @param appId your app's Application (client) ID
     * @return the builder
     */
    public static Builder builder(String appId) {
        return new Builder(appId);
    }

    /** Your app ID, in lower case. */
    public String appId() {
        return appId;
    }

    /** Where the event signing keys are fetched. */
    public String jwksUrl() {
        return jwksUrl.toString();
    }

    /** The iss every event must carry. */
    public String issuer() {
        return issuer;
    }

    /**
     * The JSON body to answer an app.events.verify event with (status 200): {"challenge": its challenge}.
     *
     * @param event a verified event of type app.events.verify
     * @return the body
     * @throws IllegalArgumentException the event has another type
     * @throws RanteEventException invalid_request: the event carries no challenge
     */
    public static Map<String, String> challengeResponse(RanteAppEvent event) {
        if (event == null || !RanteApps.VERIFY_EVENT_TYPE.equals(event.type())) {
            throw new IllegalArgumentException("Only an " + RanteApps.VERIFY_EVENT_TYPE + " event carries a challenge.");
        }
        Object challenge = event.data().get("challenge");
        if (!(challenge instanceof String text) || text.isEmpty()) {
            throw new RanteEventException("invalid_request", "The verify event carries no challenge.");
        }
        return Map.of("challenge", text);
    }

    /**
     * Verifies the body of an event request (the compact JWS) and returns the event.
     *
     * @param token the request body
     * @return the event
     * @throws RanteEventException the event is refused; answer 400 with {@link RanteEventException#body()}
     */
    public RanteAppEvent verify(String token) {
        if (token == null || token.isEmpty()) {
            throw request("The request carries no event.");
        }
        if (token.length() > RanteApps.MAX_EVENT_TOKEN_LENGTH) {
            throw request("The event is longer than " + RanteApps.MAX_EVENT_TOKEN_LENGTH + " characters.");
        }
        if (!JWS_SHAPE.matcher(token).matches()) {
            throw request("The event is not a JSON Web Token in compact form.");
        }
        int first = token.indexOf('.');
        int second = token.indexOf('.', first + 1);
        String head = token.substring(0, first);
        String body = token.substring(first + 1, second);
        Map<String, Object> header = jsonObject(head);
        if (header == null) {
            throw request("The event header cannot be read.");
        }
        if (!isEventTyp(header.get("typ"))) {
            throw request("The token is not a Security Event Token (typ secevent+jwt).");
        }
        for (String name : FORBIDDEN_HEADERS) {
            if (header.containsKey(name)) {
                throw request("The event header may not carry " + name + ".");
            }
        }
        if (!"ES256".equals(header.get("alg"))) {
            throw request("The event must be signed with ES256 (alg).");
        }
        Map<String, Object> claims = jsonObject(body);
        if (claims == null) {
            throw request("The event claims cannot be read.");
        }
        byte[] signature = decode(token.substring(second + 1));
        if (signature == null) {
            throw request("The event signature cannot be read.");
        }
        Object kid = header.get("kid");
        if (!(kid instanceof String keyId) || keyId.isEmpty()) {
            throw new RanteEventException("invalid_key", "The event names no signing key (kid).");
        }
        ECPublicKey key = signingKey(keyId);
        if (!signatureMatches(key, (head + "." + body).getBytes(StandardCharsets.US_ASCII), signature)) {
            throw new RanteEventException("authentication_failed", "The event signature is not valid.");
        }
        return event(claims);
    }

    private RanteAppEvent event(Map<String, Object> claims) {
        double now = clock.millis() / 1000.0;
        Object iss = claims.get("iss");
        if (!(iss instanceof String issText) || !issText.equals(issuer)) {
            throw new RanteEventException("invalid_issuer", "The event was not issued by Rante (iss).");
        }
        if (!audienceMatches(claims.get("aud"))) {
            throw new RanteEventException("invalid_audience", "The event is for another app (aud).");
        }
        Double iat = number(claims.get("iat"));
        if (iat == null) {
            throw request("The event has no signing time (iat).");
        }
        if (iat > now + clockSkewSeconds) {
            throw request("The event was signed in the future (iat).");
        }
        if (now - iat > maxAgeSeconds) {
            throw request("The event was signed more than " + maxAgeSeconds + " seconds ago (iat).");
        }
        Object jti = claims.get("jti");
        if (!(jti instanceof String eventId) || eventId.isEmpty()) {
            throw request("The event has no ID (jti).");
        }
        Double toe = number(claims.get("toe"));
        if (toe == null || toe < 0 || toe > MAX_TIME) {
            throw request("The event has no time of the change (toe).");
        }
        Object tid = claims.get("tid");
        if (!(tid instanceof String tenantText) || !GUID.matcher(tenantText).matches()) {
            throw request("The event names no valid tenant (tid).");
        }
        Long seq = wholeNumber(claims.get("seq"));
        if (seq == null || seq < 0 || seq > MAX_SEQUENCE) {
            throw request("The event has no valid sequence number (seq).");
        }
        Object events = claims.get("events");
        if (!(events instanceof Map<?, ?> eventMap) || eventMap.size() != 1) {
            throw request("The token must carry exactly one event (events).");
        }
        Map.Entry<?, ?> only = eventMap.entrySet().iterator().next();
        String name = String.valueOf(only.getKey());
        if (!name.startsWith(RanteApps.EVENT_TYPE_PREFIX) || name.length() == RanteApps.EVENT_TYPE_PREFIX.length()) {
            throw request("The event type is not a Rante app event (events).");
        }
        if (!(only.getValue() instanceof Map<?, ?> rawData)) {
            throw request("The event data is not a JSON object (events).");
        }
        Map<String, Object> data = new LinkedHashMap<>();
        for (Map.Entry<?, ?> e : rawData.entrySet()) {
            data.put(String.valueOf(e.getKey()), e.getValue());
        }
        return new RanteAppEvent(
                eventId,
                name.substring(RanteApps.EVENT_TYPE_PREFIX.length()),
                tenantText.toLowerCase(Locale.ROOT),
                seq,
                instant(iat),
                instant(toe),
                Collections.unmodifiableMap(data));
    }

    private boolean audienceMatches(Object aud) {
        if (aud instanceof String s) {
            return appId.equals(s.toLowerCase(Locale.ROOT));
        }
        if (aud instanceof List<?> list) {
            for (Object a : list) {
                if (a instanceof String s && appId.equals(s.toLowerCase(Locale.ROOT))) {
                    return true;
                }
            }
        }
        return false;
    }

    // ------------------------------------------------------------------------------------------- keys

    private ECPublicKey signingKey(String kid) {
        synchronized (lock) {
            Instant now = clock.instant();
            boolean stale = keysFetchedAt == null || Duration.between(keysFetchedAt, now).compareTo(KEYS_MAX_AGE) >= 0;
            boolean unknown = !keys.containsKey(kid);
            if (stale || (unknown && (keysTriedAt == null || Duration.between(keysTriedAt, now).compareTo(KEYS_COOLDOWN) >= 0))) {
                // Keys older than 10 minutes, or an unknown kid (the keys may have rotated) at most every 30 seconds.
                // A failed fetch throws invalid_key for this call and keeps the keys (stale ones are fetched again).
                keysTriedAt = now;
                keys = fetchKeys();
                keysFetchedAt = now;
            }
            ECPublicKey key = keys.get(kid);
            if (key == null) {
                throw new RanteEventException("invalid_key", "No event signing key of Rante has the event's key ID (kid).");
            }
            return key;
        }
    }

    private Map<String, ECPublicKey> fetchKeys() {
        HttpRequest request = HttpRequest.newBuilder(jwksUrl).timeout(timeout).header("Accept", "application/json").GET().build();
        HttpResponse<String> response;
        try {
            response = http.send(request, HttpResponse.BodyHandlers.ofString());
        } catch (IOException e) {
            throw new RanteEventException("invalid_key", "Rante's event signing keys could not be fetched.", e);
        } catch (InterruptedException e) {
            Thread.currentThread().interrupt();
            throw new RanteEventException("invalid_key", "Rante's event signing keys could not be fetched (interrupted).", e);
        }
        if (response.statusCode() / 100 != 2) {
            throw new RanteEventException("invalid_key", "Rante's event signing keys answered " + response.statusCode() + ".");
        }
        Map<String, Object> set;
        try {
            set = JSONObjectUtils.parse(response.body());
        } catch (ParseException | RuntimeException e) {
            set = null;
        }
        Object entries = set == null ? null : set.get("keys");
        if (!(entries instanceof List<?> list)) {
            throw new RanteEventException("invalid_key", "Rante's event signing keys are not a JSON Web Key Set.");
        }
        Map<String, ECPublicKey> found = new HashMap<>();
        for (Object entry : list) {
            if (entry instanceof Map<?, ?> jwk && jwk.get("kid") instanceof String kid && !kid.isEmpty()) {
                ECPublicKey key = ecKey(jwk);
                if (key != null) {
                    found.putIfAbsent(kid, key);
                }
            }
        }
        return Map.copyOf(found);
    }

    /** An EC P-256 signing key of the JWKS, or null for any other entry. */
    private static ECPublicKey ecKey(Map<?, ?> jwk) {
        if (!"EC".equals(jwk.get("kty")) || !"P-256".equals(jwk.get("crv"))) {
            return null;
        }
        if ((jwk.containsKey("use") && !"sig".equals(jwk.get("use"))) || (jwk.containsKey("alg") && !"ES256".equals(jwk.get("alg")))) {
            return null;
        }
        byte[] x = jwk.get("x") instanceof String xText ? decode(xText) : null;
        byte[] y = jwk.get("y") instanceof String yText ? decode(yText) : null;
        if (x == null || y == null || x.length != 32 || y.length != 32) {
            return null;
        }
        BigInteger px = new BigInteger(1, x);
        BigInteger py = new BigInteger(1, y);
        if (!onCurve(px, py)) {
            return null;
        }
        try {
            return (ECPublicKey) KeyFactory.getInstance("EC").generatePublic(new ECPublicKeySpec(new ECPoint(px, py), P256));
        } catch (GeneralSecurityException | ClassCastException e) {
            return null;
        }
    }

    private static boolean onCurve(BigInteger x, BigInteger y) {
        EllipticCurve curve = P256.getCurve();
        BigInteger p = ((ECFieldFp) curve.getField()).getP();
        if (x.compareTo(p) >= 0 || y.compareTo(p) >= 0) {
            return false;
        }
        BigInteger left = y.multiply(y).mod(p);
        BigInteger right = x.pow(3).add(curve.getA().multiply(x)).add(curve.getB()).mod(p);
        return left.equals(right);
    }

    private static boolean signatureMatches(ECPublicKey key, byte[] input, byte[] signature) {
        if (signature.length != 64) {
            return false;
        }
        BigInteger n = P256.getOrder();
        BigInteger r = new BigInteger(1, Arrays.copyOfRange(signature, 0, 32));
        BigInteger s = new BigInteger(1, Arrays.copyOfRange(signature, 32, 64));
        if (r.signum() == 0 || s.signum() == 0 || r.compareTo(n) >= 0 || s.compareTo(n) >= 0) {
            return false;
        }
        try {
            Signature verifier = Signature.getInstance("SHA256withECDSAinP1363Format");
            verifier.initVerify(key);
            verifier.update(input);
            return verifier.verify(signature);
        } catch (GeneralSecurityException e) {
            return false;
        }
    }

    private static ECParameterSpec p256() {
        try {
            AlgorithmParameters parameters = AlgorithmParameters.getInstance("EC");
            parameters.init(new ECGenParameterSpec("secp256r1"));
            return parameters.getParameterSpec(ECParameterSpec.class);
        } catch (GeneralSecurityException e) {
            throw new IllegalStateException("This Java runtime has no P-256 curve.", e);
        }
    }

    // ------------------------------------------------------------------------------------------- helpers

    /** A typ of secevent+jwt (a lifecycle event), in any case, with or without the application/ prefix. */
    static boolean isEventTyp(Object value) {
        if (!(value instanceof String typ)) {
            return false;
        }
        String lower = typ.toLowerCase(Locale.ROOT);
        if (lower.startsWith("application/")) {
            lower = lower.substring("application/".length());
        }
        return "secevent+jwt".equals(lower);
    }

    private static byte[] decode(String segment) {
        try {
            return Base64.getUrlDecoder().decode(segment);
        } catch (IllegalArgumentException e) {
            return null;
        }
    }

    private static Map<String, Object> jsonObject(String segment) {
        byte[] bytes = decode(segment);
        if (bytes == null) {
            return null;
        }
        try {
            String text = StandardCharsets.UTF_8.newDecoder()
                    .onMalformedInput(CodingErrorAction.REPORT)
                    .onUnmappableCharacter(CodingErrorAction.REPORT)
                    .decode(ByteBuffer.wrap(bytes))
                    .toString();
            return JSONObjectUtils.parse(text);
        } catch (CharacterCodingException | ParseException | RuntimeException | StackOverflowError e) {
            return null;
        }
    }

    /** A JSON number (not text), finite. */
    private static Double number(Object value) {
        if (value instanceof Long || value instanceof Integer) {
            return ((Number) value).doubleValue();
        }
        if (value instanceof Double d && Double.isFinite(d)) {
            return d;
        }
        return null;
    }

    /** A JSON number (not text) without a fraction. */
    private static Long wholeNumber(Object value) {
        if (value instanceof Long || value instanceof Integer) {
            return ((Number) value).longValue();
        }
        if (value instanceof Double d && Double.isFinite(d) && d == Math.rint(d) && Math.abs(d) <= MAX_SEQUENCE) {
            return d.longValue();
        }
        return null;
    }

    private static Instant instant(double seconds) {
        double whole = Math.floor(seconds);
        return Instant.ofEpochSecond((long) whole, Math.round((seconds - whole) * 1_000_000_000L));
    }

    private static RanteEventException request(String description) {
        return new RanteEventException("invalid_request", description);
    }

    private static RanteAppsException config(String message) {
        return new RanteAppsException("invalid_configuration", message);
    }

    /** Builds a {@link RanteEventVerifier}. */
    public static final class Builder {
        private final String appId;
        private String jwksUrl = RanteApps.DEFAULT_EVENTS_JWKS_URL;
        private String issuer = RanteApps.DEFAULT_EVENTS_ISSUER;
        private Duration maxAge = Duration.ofSeconds(300);
        private Duration clockSkew = Duration.ofSeconds(60);
        private Duration timeout = Duration.ofSeconds(5);
        private HttpClient httpClient;
        private Clock clock = Clock.systemUTC();

        private Builder(String appId) {
            this.appId = appId;
        }

        /** Default https://api.rante.com/api/v1/app-events/keys. http is accepted for localhost only, for tests. */
        public Builder jwksUrl(String value) {
            this.jwksUrl = value;
            return this;
        }

        /** The exact iss of every event. Default https://api.rante.com/app-events. */
        public Builder issuer(String value) {
            this.issuer = value;
            return this;
        }

        /** How long after iat an event is accepted. Default 300 seconds. */
        public Builder maxAge(Duration value) {
            this.maxAge = value;
            return this;
        }

        /** How far in the future an iat is tolerated. Default 60 seconds. */
        public Builder clockSkew(Duration value) {
            this.clockSkew = value;
            return this;
        }

        /** Timeout of each key fetch. Default 5 seconds. */
        public Builder timeout(Duration value) {
            this.timeout = value;
            return this;
        }

        /** The HttpClient for the key fetches (for proxies or tests). */
        public Builder httpClient(HttpClient value) {
            this.httpClient = value;
            return this;
        }

        /** The clock for iat and the key cache (for tests). Default the system clock. */
        public Builder clock(Clock value) {
            this.clock = value;
            return this;
        }

        /** Builds the verifier; throws {@link RanteAppsException} (invalid_configuration) for bad options. */
        public RanteEventVerifier build() {
            return new RanteEventVerifier(this);
        }
    }
}
