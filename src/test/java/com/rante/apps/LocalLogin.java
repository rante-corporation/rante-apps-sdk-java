package com.rante.apps;

import com.nimbusds.jose.JWSAlgorithm;
import com.nimbusds.jose.jwk.Curve;
import com.nimbusds.jose.jwk.ECKey;
import com.nimbusds.jose.jwk.KeyUse;
import com.nimbusds.jose.jwk.RSAKey;
import com.nimbusds.jose.util.JSONObjectUtils;
import com.sun.net.httpserver.HttpExchange;
import com.sun.net.httpserver.HttpServer;

import java.io.IOException;
import java.io.InputStream;
import java.io.OutputStream;
import java.net.InetSocketAddress;
import java.nio.charset.StandardCharsets;
import java.security.KeyPair;
import java.security.KeyPairGenerator;
import java.security.PrivateKey;
import java.security.PublicKey;
import java.security.Signature;
import java.security.interfaces.ECPublicKey;
import java.security.interfaces.RSAPublicKey;
import java.security.spec.ECGenParameterSpec;
import java.util.ArrayList;
import java.util.Base64;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.concurrent.CopyOnWriteArrayList;
import java.util.concurrent.atomic.AtomicInteger;
import java.util.regex.Matcher;
import java.util.regex.Pattern;
import javax.crypto.Mac;
import javax.crypto.spec.SecretKeySpec;

/**
 * A local stand-in for Rante Login's key publishing, for the tests: the OpenID configuration and the JWKS on
 * 127.0.0.1, with keys generated for the run, plus a signer that builds the tokens of conformance/tokens.json.
 */
final class LocalLogin implements AutoCloseable {
    private static final Pattern NOW = Pattern.compile("^\\$now([+-]\\d+)?$");

    final KeyPair rsa1;
    final KeyPair rsa2;
    final KeyPair rsaOther;
    final KeyPair ec1;
    final List<Map<String, Object>> published = new CopyOnWriteArrayList<>();
    final AtomicInteger discoveryCount = new AtomicInteger();
    final AtomicInteger jwksCount = new AtomicInteger();
    /** ok, not-found (discovery answers 404) or other-issuer. */
    volatile String mode = "ok";
    final String origin;
    private final HttpServer server;

    LocalLogin() throws Exception {
        KeyPairGenerator rsaGenerator = KeyPairGenerator.getInstance("RSA");
        rsaGenerator.initialize(2048);
        rsa1 = rsaGenerator.generateKeyPair();
        rsa2 = rsaGenerator.generateKeyPair();
        rsaOther = rsaGenerator.generateKeyPair();
        KeyPairGenerator ecGenerator = KeyPairGenerator.getInstance("EC");
        ecGenerator.initialize(new ECGenParameterSpec("secp256r1"));
        ec1 = ecGenerator.generateKeyPair();
        published.add(rsaJwk(rsa1, "key-1"));
        published.add(new ECKey.Builder(Curve.P_256, (ECPublicKey) ec1.getPublic()).keyID("ec-1").algorithm(JWSAlgorithm.ES256)
                .keyUse(KeyUse.SIGNATURE).build().toJSONObject());

        server = HttpServer.create(new InetSocketAddress("127.0.0.1", 0), 0);
        origin = "http://127.0.0.1:" + server.getAddress().getPort();
        server.createContext("/common/v2.0/.well-known/openid-configuration", exchange -> {
            discoveryCount.incrementAndGet();
            if ("not-found".equals(mode)) {
                exchange.sendResponseHeaders(404, -1);
                exchange.close();
                return;
            }
            String issuer = "other-issuer".equals(mode) ? "https://evil.example/common/v2.0" : origin + "/common/v2.0";
            send(exchange, Map.of("issuer", issuer, "jwks_uri", origin + "/common/discovery/v2.0/keys"));
        });
        server.createContext("/common/discovery/v2.0/keys", exchange -> {
            jwksCount.incrementAndGet();
            send(exchange, Map.of("keys", new ArrayList<>(published)));
        });
        server.start();
    }

    private static Map<String, Object> rsaJwk(KeyPair pair, String kid) {
        return new RSAKey.Builder((RSAPublicKey) pair.getPublic()).keyID(kid).algorithm(JWSAlgorithm.RS256).keyUse(KeyUse.SIGNATURE)
                .build().toJSONObject();
    }

    private static void send(HttpExchange exchange, Map<String, ?> body) throws IOException {
        try (InputStream in = exchange.getRequestBody()) {
            in.readAllBytes();
        }
        byte[] data = JSONObjectUtils.toJSONString(body).getBytes(StandardCharsets.UTF_8);
        exchange.getResponseHeaders().set("Content-Type", "application/json");
        exchange.sendResponseHeaders(200, data.length);
        try (OutputStream out = exchange.getResponseBody()) {
            out.write(data);
        }
    }

    void publishSecondKey() {
        published.add(rsaJwk(rsa2, "key-2"));
    }

    @Override
    public void close() {
        server.stop(0);
    }

    static String b64(byte[] data) {
        return Base64.getUrlEncoder().withoutPadding().encodeToString(data);
    }

    private static byte[] sign(String algorithm, PrivateKey key, byte[] data) throws Exception {
        Signature signature = Signature.getInstance(algorithm);
        signature.initSign(key);
        signature.update(data);
        return signature.sign();
    }

    private static String pem(PublicKey key) {
        return "-----BEGIN PUBLIC KEY-----\n" + Base64.getMimeEncoder(64, "\n".getBytes(StandardCharsets.US_ASCII)).encodeToString(key.getEncoded())
                + "\n-----END PUBLIC KEY-----\n";
    }

    /** Signs header + claims. how: key-1 | key-2 | other-key | es256 | hs256-public-key | none. */
    String token(Map<String, Object> header, Map<String, Object> claims, String how) throws Exception {
        Map<String, Object> head = new LinkedHashMap<>(header);
        switch (how) {
            case "es256" -> {
                head.put("alg", "ES256");
                head.put("kid", "ec-1");
            }
            case "hs256-public-key" -> head.put("alg", "HS256");
            case "none" -> head.put("alg", "none");
            case "key-2" -> head.put("kid", "key-2");
            default -> {
            }
        }
        String input = b64(JSONObjectUtils.toJSONString(head).getBytes(StandardCharsets.UTF_8)) + "."
                + b64(JSONObjectUtils.toJSONString(claims).getBytes(StandardCharsets.UTF_8));
        byte[] data = input.getBytes(StandardCharsets.US_ASCII);
        byte[] signature = switch (how) {
            case "none" -> new byte[0];
            case "es256" -> sign("SHA256withECDSAinP1363Format", ec1.getPrivate(), data);
            case "hs256-public-key" -> {
                Mac mac = Mac.getInstance("HmacSHA256");
                mac.init(new SecretKeySpec(pem(rsa1.getPublic()).getBytes(StandardCharsets.US_ASCII), "HmacSHA256"));
                yield mac.doFinal(data);
            }
            case "other-key" -> sign("SHA256withRSA", rsaOther.getPrivate(), data);
            case "key-2" -> sign("SHA256withRSA", rsa2.getPrivate(), data);
            default -> sign("SHA256withRSA", rsa1.getPrivate(), data);
        };
        return input + "." + b64(signature);
    }

    // ------------------------------------------------------------------------------------------- conformance cases

    static Map<String, Object> loadCases() throws Exception {
        try (InputStream in = LocalLogin.class.getResourceAsStream("/conformance/tokens.json")) {
            return JSONObjectUtils.parse(new String(in.readAllBytes(), StandardCharsets.UTF_8));
        }
    }

    /** Replaces the placeholders of conformance/tokens.json (see its description). */
    Object resolve(Map<String, Object> doc, Object value, long now) {
        if (value instanceof String text) {
            Matcher m = NOW.matcher(text);
            if (m.matches()) {
                return now + (m.group(1) == null ? 0 : Long.parseLong(m.group(1)));
            }
            String clientId = (String) doc.get("clientId");
            String tenantId = (String) doc.get("tenantId");
            return text.replace("$iss", "$authority/$tenantId/v2.0")
                    .replace("$authority", origin)
                    .replace("$CLIENTID", clientId.toUpperCase(java.util.Locale.ROOT))
                    .replace("$clientId", clientId)
                    .replace("$TENANTID", tenantId.toUpperCase(java.util.Locale.ROOT))
                    .replace("$otherTenantId", (String) doc.get("otherTenantId"))
                    .replace("$tenantId", tenantId)
                    .replace("$userId", (String) doc.get("userId"));
        }
        if (value instanceof List<?> list) {
            List<Object> out = new ArrayList<>();
            for (Object item : list) {
                out.add(resolve(doc, item, now));
            }
            return out;
        }
        if (value instanceof Map<?, ?> map) {
            Map<String, Object> out = new LinkedHashMap<>();
            for (Map.Entry<?, ?> e : map.entrySet()) {
                out.put((String) e.getKey(), resolve(doc, e.getValue(), now));
            }
            return out;
        }
        return value;
    }

    /** Builds the token of one conformance case. */
    @SuppressWarnings("unchecked")
    String buildToken(Map<String, Object> doc, Map<String, Object> testCase, long now) throws Exception {
        if (testCase.containsKey("raw")) {
            return (String) testCase.get("raw");
        }
        Map<String, Object> header = (Map<String, Object>) resolve(doc, doc.get("header"), now);
        if (testCase.get("header") instanceof Map<?, ?> extra) {
            header.putAll((Map<String, Object>) resolve(doc, extra, now));
        }
        Map<String, Object> claims = (Map<String, Object>) resolve(doc, doc.get("claims"), now);
        if (testCase.get("claims") instanceof Map<?, ?> changes) {
            for (Map.Entry<String, Object> e : ((Map<String, Object>) resolve(doc, changes, now)).entrySet()) {
                if (e.getValue() == null) {
                    claims.remove(e.getKey());
                } else {
                    claims.put(e.getKey(), e.getValue());
                }
            }
        }
        String how = testCase.get("sign") instanceof String s ? s : "key-1";
        String token = token(header, claims, how);
        if (Boolean.TRUE.equals(testCase.get("tamper"))) {
            String[] parts = token.split("\\.", -1);
            Map<String, Object> changed = new LinkedHashMap<>(claims);
            changed.put("oid", "00000000-aaaa-bbbb-cccc-000000000000");
            parts[1] = b64(JSONObjectUtils.toJSONString(changed).getBytes(StandardCharsets.UTF_8));
            token = String.join(".", parts);
        }
        return token;
    }
}
