package com.rante.apps;

import com.nimbusds.jose.JOSEException;
import com.nimbusds.jose.JWSHeader;
import com.nimbusds.jose.JWSVerifier;
import com.nimbusds.jose.crypto.ECDSAVerifier;
import com.nimbusds.jose.crypto.RSASSAVerifier;
import com.nimbusds.jose.jwk.Curve;
import com.nimbusds.jose.jwk.ECKey;
import com.nimbusds.jose.jwk.JWK;
import com.nimbusds.jose.jwk.JWKSet;
import com.nimbusds.jose.jwk.KeyUse;
import com.nimbusds.jose.jwk.RSAKey;
import com.nimbusds.jose.util.JSONObjectUtils;
import com.nimbusds.jwt.SignedJWT;

import java.io.IOException;
import java.net.URI;
import java.net.http.HttpClient;
import java.net.http.HttpRequest;
import java.net.http.HttpResponse;
import java.text.ParseException;
import java.time.Duration;
import java.time.Instant;
import java.util.ArrayList;
import java.util.Collections;
import java.util.HashMap;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Set;
import java.util.regex.Pattern;

/**
 * Checks Rante app access tokens for one app, as described in docs/tokens.md of
 * github.com/rante-corporation/rante-apps-sdk. Create one per app and reuse it: it caches Rante Login's signing keys.
 * Thread-safe.
 */
public final class RanteAppTokenVerifier {
    private static final Pattern GUID = Pattern.compile("^[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}$");
    private static final Pattern JWT_SHAPE = Pattern.compile("^[A-Za-z0-9_-]+\\.[A-Za-z0-9_-]+\\.[A-Za-z0-9_-]*$");
    private static final Set<String> SUPPORTED_ALGORITHMS = Set.of("RS256", "ES256");
    private static final Set<String> LOCAL_HOSTS = Set.of("localhost", "127.0.0.1", "[::1]", "::1");

    private final String clientId;
    private final List<String> audiences;
    private final String authority;
    private final Set<String> tenants;
    private final List<String> requiredScopes;
    private final long clockSkewSeconds;
    private final Set<String> algorithms;
    private final Duration timeout;
    private final Duration jwksCooldown;
    private final Duration jwksMaxAge;
    private final HttpClient http;
    private final Object refreshLock = new Object();
    private volatile Snapshot snapshot;
    private volatile String jwksUri;

    private record Snapshot(Map<String, JWK> keys, Instant fetchedAt) {
    }

    private RanteAppTokenVerifier(Builder b) {
        if (!isGuid(b.clientId)) {
            throw config("clientId must be your app's Application (client) ID, a GUID.");
        }
        this.clientId = b.clientId.toLowerCase(Locale.ROOT);
        List<String> aud = new ArrayList<>();
        aud.add(clientId);
        for (String a : checked(b.extraAudiences, "extraAudiences", s -> !s.isEmpty())) {
            aud.add(a.toLowerCase(Locale.ROOT));
        }
        this.audiences = List.copyOf(aud);
        this.authority = normalizeAuthority(b.authority);
        List<String> allowed = new ArrayList<>();
        for (String t : checked(b.tenants, "tenants", RanteAppTokenVerifier::isGuid)) {
            allowed.add(t.toLowerCase(Locale.ROOT));
        }
        this.tenants = allowed.isEmpty() ? null : Set.copyOf(allowed);
        this.requiredScopes = List.copyOf(checked(b.requiredScopes, "requiredScopes", s -> !s.isEmpty() && s.chars().noneMatch(Character::isWhitespace)));
        if (b.clockSkew == null || b.clockSkew.isNegative() || b.clockSkew.compareTo(Duration.ofMinutes(10)) > 0) {
            throw config("clockSkew must be between 0 and 10 minutes.");
        }
        this.clockSkewSeconds = b.clockSkew.getSeconds();
        if (b.algorithms == null || b.algorithms.isEmpty() || !SUPPORTED_ALGORITHMS.containsAll(b.algorithms)) {
            throw config("algorithms must be a non-empty subset of RS256, ES256.");
        }
        this.algorithms = Set.copyOf(b.algorithms);
        if (b.timeout == null || b.timeout.isNegative() || b.timeout.isZero() || b.jwksCooldown == null || b.jwksCooldown.isNegative()
                || b.jwksMaxAge == null || b.jwksMaxAge.isNegative() || b.jwksMaxAge.isZero()) {
            throw config("timeout and jwksMaxAge must be positive, jwksCooldown not negative.");
        }
        this.timeout = b.timeout;
        this.jwksCooldown = b.jwksCooldown;
        this.jwksMaxAge = b.jwksMaxAge;
        this.http = b.httpClient != null ? b.httpClient
                : HttpClient.newBuilder().connectTimeout(timeout).followRedirects(HttpClient.Redirect.NEVER).build();
    }

    /**
     * Starts building a verifier.
     *
     * @param clientId your app's Application (client) ID
     * @return the builder
     */
    public static Builder builder(String clientId) {
        return new Builder(clientId);
    }

    /** Your client ID, in lower case. */
    public String clientId() {
        return clientId;
    }

    /** The authority, such as https://login.rante.com. */
    public String authority() {
        return authority;
    }

    /**
     * Verifies a raw JWT (without "Bearer ") and returns who it is for.
     *
     * @param token the token
     * @return the principal
     * @throws RanteAppsException the token is missing or refused, or Rante Login could not be reached
     */
    public RanteAppPrincipal verify(String token) {
        if (token == null || token.isEmpty()) {
            throw new RanteAppsException("missing_token", "No access token was sent.");
        }
        if (token.length() > 16384 || !JWT_SHAPE.matcher(token).matches()) {
            throw invalid("The access token is not a JSON Web Token.", null);
        }
        SignedJWT jwt;
        try {
            jwt = SignedJWT.parse(token);
        } catch (ParseException e) {
            throw invalid("The access token cannot be read.", e);
        }
        JWSHeader header = jwt.getHeader();
        if (header.getType() != null && RanteEventVerifier.isEventTyp(header.getType().getType())) {
            throw invalid("The token is a Rante lifecycle event, not an access token (typ).", null);
        }
        String alg = header.getAlgorithm().getName();
        if (!algorithms.contains(alg)) {
            throw invalid("The access token is signed with " + alg + ", which is not accepted.", null);
        }
        String kid = header.getKeyID();
        if (kid == null || kid.isEmpty()) {
            throw invalid("The access token names no signing key (kid).", null);
        }
        JWK key = signingKey(kid);
        try {
            JWSVerifier verifier;
            if ("RS256".equals(alg) && key instanceof RSAKey rsa) {
                verifier = new RSASSAVerifier(rsa);
            } else if ("ES256".equals(alg) && key instanceof ECKey ec && Curve.P_256.equals(ec.getCurve())) {
                verifier = new ECDSAVerifier(ec);
            } else {
                throw invalid("The access token's algorithm does not match its signing key.", null);
            }
            if (!jwt.verify(verifier)) {
                throw invalid("The access token signature is not valid.", null);
            }
        } catch (JOSEException e) {
            throw invalid("The access token signature cannot be checked.", e);
        }
        Map<String, Object> claims;
        try {
            claims = jwt.getJWTClaimsSet().toJSONObject();
        } catch (ParseException e) {
            throw invalid("The access token claims cannot be read.", e);
        }
        return principal(claims);
    }

    private RanteAppPrincipal principal(Map<String, Object> claims) {
        long now = Instant.now().getEpochSecond();
        Object exp = claims.get("exp");
        if (!(exp instanceof Number expNumber)) {
            throw invalid("The access token has no expiry (exp).", null);
        }
        if (expNumber.doubleValue() <= now - clockSkewSeconds) {
            throw new RanteAppsException("token_expired", "The access token has expired.");
        }
        Object nbf = claims.get("nbf");
        if (nbf != null && (!(nbf instanceof Number n) || n.doubleValue() > now + clockSkewSeconds)) {
            throw invalid("The access token is not valid yet (nbf).", null);
        }
        Object iat = claims.get("iat");
        if (iat != null && (!(iat instanceof Number i) || i.doubleValue() > now + clockSkewSeconds)) {
            throw invalid("The access token was issued in the future (iat).", null);
        }
        String tid = text(claims, "tid");
        if (!isGuid(tid)) {
            throw invalid("The access token names no valid tenant (tid).", null);
        }
        String tenantId = tid.toLowerCase(Locale.ROOT);
        String issuer = authority + "/" + tenantId + "/v2.0";
        String iss = text(claims, "iss");
        if (iss == null || !iss.equalsIgnoreCase(issuer)) {
            throw invalid("The access token was not issued by Rante Login for its tenant (iss).", null);
        }
        if (!audienceMatches(claims.get("aud"))) {
            throw invalid("The access token was issued for another app (aud).", null);
        }
        String oid = text(claims, "oid");
        if (!isGuid(oid)) {
            throw invalid("The access token names no person (oid).", null);
        }
        if (claims.containsKey("idtyp") && !"user".equals(claims.get("idtyp"))) {
            throw invalid("The access token is not a person's token (idtyp).", null);
        }
        if (tenants != null && !tenants.contains(tenantId)) {
            throw new RanteAppsException("tenant_not_allowed", "This tenant may not use this app.");
        }
        List<String> scopes = new ArrayList<>();
        String scp = text(claims, "scp");
        if (scp != null) {
            for (String s : scp.split(" ")) {
                if (!s.isEmpty()) {
                    scopes.add(s);
                }
            }
        }
        List<String> missing = new ArrayList<>();
        for (String s : requiredScopes) {
            if (!scopes.contains(s)) {
                missing.add(s);
            }
        }
        if (!missing.isEmpty()) {
            throw new RanteAppsException("insufficient_scope", "The access token lacks the scope" + (missing.size() > 1 ? "s " : " ")
                    + String.join(", ", missing) + ".", requiredScopes, null);
        }
        List<String> roles = new ArrayList<>();
        if (claims.get("roles") instanceof List<?> list) {
            for (Object role : list) {
                if (role instanceof String r) {
                    roles.add(r);
                }
            }
        }
        return new RanteAppPrincipal(
                oid.toLowerCase(Locale.ROOT),
                tenantId,
                text(claims, "sub"),
                text(claims, "name"),
                text(claims, "preferred_username"),
                text(claims, "email"),
                clientId,
                text(claims, "azp"),
                List.copyOf(scopes),
                List.copyOf(roles),
                iat instanceof Number issued ? Instant.ofEpochSecond(issued.longValue()) : null,
                Instant.ofEpochSecond(expNumber.longValue()),
                iss,
                Collections.unmodifiableMap(new LinkedHashMap<>(claims)));
    }

    private boolean audienceMatches(Object aud) {
        if (aud instanceof String s) {
            return audiences.contains(s.toLowerCase(Locale.ROOT));
        }
        if (aud instanceof List<?> list) {
            for (Object a : list) {
                if (a instanceof String s && audiences.contains(s.toLowerCase(Locale.ROOT))) {
                    return true;
                }
            }
        }
        return false;
    }

    // ------------------------------------------------------------------------------------------- keys

    private JWK signingKey(String kid) {
        Snapshot current = snapshot;
        if (current != null && Duration.between(current.fetchedAt(), Instant.now()).compareTo(jwksMaxAge) <= 0
                && current.keys().containsKey(kid)) {
            return current.keys().get(kid);
        }
        synchronized (refreshLock) {
            current = snapshot;
            Instant now = Instant.now();
            boolean stale = current == null || Duration.between(current.fetchedAt(), now).compareTo(jwksMaxAge) > 0;
            if (stale || (!current.keys().containsKey(kid) && Duration.between(current.fetchedAt(), now).compareTo(jwksCooldown) >= 0)) {
                current = fetchKeys();
                snapshot = current;
            }
            JWK key = current.keys().get(kid);
            if (key == null) {
                throw invalid("No signing key of Rante Login matches the access token.", null);
            }
            return key;
        }
    }

    private Snapshot fetchKeys() {
        if (jwksUri == null) {
            String text = get(authority + "/common/v2.0/.well-known/openid-configuration", "discovery_failed",
                    "Rante Login's OpenID configuration");
            Map<String, Object> metadata;
            try {
                metadata = JSONObjectUtils.parse(text);
            } catch (ParseException e) {
                throw new RanteAppsException("discovery_failed", "Rante Login's OpenID configuration is not JSON.", List.of(), e);
            }
            if (!(authority + "/common/v2.0").equals(metadata.get("issuer"))) {
                throw new RanteAppsException("discovery_failed", "Rante Login's OpenID configuration names another issuer.");
            }
            Object uri = metadata.get("jwks_uri");
            URI parsed = null;
            try {
                parsed = uri instanceof String s ? URI.create(s) : null;
            } catch (IllegalArgumentException e) {
                parsed = null;
            }
            if (parsed == null || !("https".equals(parsed.getScheme())
                    || ("http".equals(parsed.getScheme()) && parsed.getHost() != null && LOCAL_HOSTS.contains(parsed.getHost().toLowerCase(Locale.ROOT))))) {
                throw new RanteAppsException("discovery_failed", "Rante Login's OpenID configuration has no valid https jwks_uri.");
            }
            jwksUri = (String) uri;
        }
        String json = get(jwksUri, "network_error", "Rante Login's signing keys");
        JWKSet set;
        try {
            set = JWKSet.parse(json);
        } catch (ParseException e) {
            throw new RanteAppsException("network_error", "Rante Login's signing keys are not a JSON Web Key Set.", List.of(), e);
        }
        Map<String, JWK> keys = new HashMap<>();
        for (JWK k : set.getKeys()) {
            if (k.getKeyID() != null && (k.getKeyUse() == null || KeyUse.SIGNATURE.equals(k.getKeyUse()))) {
                keys.putIfAbsent(k.getKeyID(), k);
            }
        }
        return new Snapshot(Map.copyOf(keys), Instant.now());
    }

    private String get(String url, String failureCode, String what) {
        HttpRequest request = HttpRequest.newBuilder(URI.create(url)).timeout(timeout).header("Accept", "application/json").GET().build();
        HttpResponse<String> response;
        try {
            response = http.send(request, HttpResponse.BodyHandlers.ofString());
        } catch (IOException e) {
            throw new RanteAppsException("network_error", what + " could not be fetched.", List.of(), e);
        } catch (InterruptedException e) {
            Thread.currentThread().interrupt();
            throw new RanteAppsException("network_error", what + " could not be fetched (interrupted).", List.of(), e);
        }
        if (response.statusCode() / 100 != 2) {
            throw new RanteAppsException(failureCode, what + " answered " + response.statusCode() + ".");
        }
        return response.body();
    }

    // ------------------------------------------------------------------------------------------- helpers

    private static RanteAppsException invalid(String message, Throwable cause) {
        return new RanteAppsException("invalid_token", message, List.of(), cause);
    }

    private static RanteAppsException config(String message) {
        return new RanteAppsException("invalid_configuration", message);
    }

    private static boolean isGuid(String value) {
        return value != null && GUID.matcher(value).matches();
    }

    private static String text(Map<String, Object> claims, String name) {
        return claims.get(name) instanceof String s ? s : null;
    }

    private static List<String> checked(List<String> values, String name, java.util.function.Predicate<String> check) {
        if (values == null) {
            return List.of();
        }
        for (String value : values) {
            if (value == null || !check.test(value)) {
                throw config(name + " has an invalid entry: \"" + value + "\".");
            }
        }
        return values;
    }

    private static String normalizeAuthority(String value) {
        URI uri;
        try {
            uri = value == null ? null : URI.create(value);
        } catch (IllegalArgumentException e) {
            uri = null;
        }
        if (uri == null || uri.getScheme() == null || uri.getHost() == null) {
            throw config("authority must be an absolute URL such as https://login.rante.com.");
        }
        String scheme = uri.getScheme().toLowerCase(Locale.ROOT);
        String host = uri.getHost().toLowerCase(Locale.ROOT);
        if (!"https".equals(scheme) && !("http".equals(scheme) && LOCAL_HOSTS.contains(host))) {
            throw config("authority must use https (http is accepted only for localhost, for tests).");
        }
        String path = uri.getRawPath();
        if ((path != null && !path.isEmpty() && !"/".equals(path)) || uri.getRawQuery() != null || uri.getRawFragment() != null
                || uri.getRawUserInfo() != null) {
            throw config("authority is an origin only, such as https://login.rante.com.");
        }
        return scheme + "://" + host + (uri.getPort() == -1 ? "" : ":" + uri.getPort());
    }

    /** Builds a {@link RanteAppTokenVerifier}. */
    public static final class Builder {
        private final String clientId;
        private List<String> tenants = List.of();
        private List<String> requiredScopes = List.of();
        private List<String> extraAudiences = List.of();
        private String authority = RanteApps.DEFAULT_AUTHORITY;
        private Duration clockSkew = Duration.ofSeconds(60);
        private List<String> algorithms = List.of("RS256");
        private Duration timeout = Duration.ofSeconds(5);
        private Duration jwksCooldown = Duration.ofSeconds(30);
        private Duration jwksMaxAge = Duration.ofMinutes(10);
        private HttpClient httpClient;

        private Builder(String clientId) {
            this.clientId = clientId;
        }

        /** Accept tokens of these tenants only. */
        public Builder tenants(List<String> value) {
            this.tenants = value;
            return this;
        }

        /** Scopes every token must have (from its scp claim). */
        public Builder requiredScopes(List<String> value) {
            this.requiredScopes = value;
            return this;
        }

        /** Audiences accepted besides the client ID, such as api://{clientId}. */
        public Builder extraAudiences(List<String> value) {
            this.extraAudiences = value;
            return this;
        }

        /** Default https://login.rante.com. http is accepted for localhost only, for tests. */
        public Builder authority(String value) {
            this.authority = value;
            return this;
        }

        /** Clock difference tolerated for exp, nbf and iat. Default 60 seconds. */
        public Builder clockSkew(Duration value) {
            this.clockSkew = value;
            return this;
        }

        /** Default RS256. RS256 and ES256 are supported. */
        public Builder algorithms(List<String> value) {
            this.algorithms = value;
            return this;
        }

        /** Timeout of each request to Rante Login. Default 5 seconds. */
        public Builder timeout(Duration value) {
            this.timeout = value;
            return this;
        }

        /** Minimum time between two key fetches (an unknown kid triggers one). Default 30 seconds. */
        public Builder jwksCooldown(Duration value) {
            this.jwksCooldown = value;
            return this;
        }

        /** How long fetched keys are used before they are fetched again. Default 10 minutes. */
        public Builder jwksMaxAge(Duration value) {
            this.jwksMaxAge = value;
            return this;
        }

        /** The HttpClient for Rante Login (for proxies or tests). */
        public Builder httpClient(HttpClient value) {
            this.httpClient = value;
            return this;
        }

        /** Builds the verifier; throws {@link RanteAppsException} (invalid_configuration) for bad options. */
        public RanteAppTokenVerifier build() {
            return new RanteAppTokenVerifier(this);
        }
    }
}
