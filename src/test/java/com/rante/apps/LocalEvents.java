package com.rante.apps;

import com.nimbusds.jose.JWSAlgorithm;
import com.nimbusds.jose.jwk.Curve;
import com.nimbusds.jose.jwk.ECKey;
import com.nimbusds.jose.jwk.KeyUse;
import com.nimbusds.jose.jwk.RSAKey;
import com.nimbusds.jose.util.JSONObjectUtils;
import com.sun.net.httpserver.HttpServer;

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
import java.util.Locale;
import java.util.Map;
import java.util.concurrent.CopyOnWriteArrayList;
import java.util.concurrent.atomic.AtomicInteger;
import java.util.regex.Matcher;
import java.util.regex.Pattern;
import javax.crypto.Mac;
import javax.crypto.spec.SecretKeySpec;

/**
 * A local stand-in for Rante's event key publishing, for the tests: a JWKS on 127.0.0.1 with keys generated for the
 * run, plus a signer that builds the tokens of conformance/events.json.
 */
final class LocalEvents implements AutoCloseable {
    private static final Pattern NOW = Pattern.compile("^\\$now([+-]\\d+)?$");
    private static final String ES256 = "SHA256withECDSAinP1363Format";

    final KeyPair ec1;
    final KeyPair ec2;
    final KeyPair other;
    final KeyPair rsa1;
    /** The RFC 7638 thumbprints of ec-1 and ec-2: their kid. */
    final String kid;
    final String kid2;
    final List<Map<String, Object>> published = new CopyOnWriteArrayList<>();
    final AtomicInteger count = new AtomicInteger();
    /** ok, error (the JWKS answers 500) or not-json. */
    volatile String mode = "ok";
    final String jwksUrl;
    private final HttpServer server;

    LocalEvents() throws Exception {
        KeyPairGenerator ecGenerator = KeyPairGenerator.getInstance("EC");
        ecGenerator.initialize(new ECGenParameterSpec("secp256r1"));
        ec1 = ecGenerator.generateKeyPair();
        ec2 = ecGenerator.generateKeyPair();
        other = ecGenerator.generateKeyPair();
        KeyPairGenerator rsaGenerator = KeyPairGenerator.getInstance("RSA");
        rsaGenerator.initialize(2048);
        rsa1 = rsaGenerator.generateKeyPair();
        kid = new ECKey.Builder(Curve.P_256, (ECPublicKey) ec1.getPublic()).build().computeThumbprint().toString();
        kid2 = new ECKey.Builder(Curve.P_256, (ECPublicKey) ec2.getPublic()).build().computeThumbprint().toString();
        published.add(ecJwk(ec1, kid));
        published.add(ecJwk(ec2, kid2));
        published.add(new RSAKey.Builder((RSAPublicKey) rsa1.getPublic()).keyID("rsa-1").algorithm(JWSAlgorithm.RS256)
                .keyUse(KeyUse.SIGNATURE).build().toJSONObject());

        server = HttpServer.create(new InetSocketAddress("127.0.0.1", 0), 0);
        jwksUrl = "http://127.0.0.1:" + server.getAddress().getPort() + "/api/v1/app-events/keys";
        server.createContext("/api/v1/app-events/keys", exchange -> {
            count.incrementAndGet();
            try (InputStream in = exchange.getRequestBody()) {
                in.readAllBytes();
            }
            if ("error".equals(mode)) {
                exchange.sendResponseHeaders(500, -1);
                exchange.close();
                return;
            }
            String text = "not-json".equals(mode) ? "not json" : JSONObjectUtils.toJSONString(Map.of("keys", new ArrayList<>(published)));
            byte[] data = text.getBytes(StandardCharsets.UTF_8);
            exchange.getResponseHeaders().set("Content-Type", "application/json");
            exchange.sendResponseHeaders(200, data.length);
            try (OutputStream out = exchange.getResponseBody()) {
                out.write(data);
            }
        });
        server.start();
    }

    private static Map<String, Object> ecJwk(KeyPair pair, String keyId) {
        return new ECKey.Builder(Curve.P_256, (ECPublicKey) pair.getPublic()).keyID(keyId).algorithm(JWSAlgorithm.ES256)
                .keyUse(KeyUse.SIGNATURE).build().toJSONObject();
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

    /** Signs header + claims. how: es256 | es256-second | other-key | rs256 | hs256-public-key | none. */
    String token(Map<String, Object> header, Map<String, Object> claims, String how) throws Exception {
        Map<String, Object> head = new LinkedHashMap<>(header);
        switch (how) {
            case "es256-second" -> head.put("kid", kid2);
            case "rs256" -> {
                head.put("alg", "RS256");
                head.put("kid", "rsa-1");
            }
            case "hs256-public-key" -> head.put("alg", "HS256");
            case "none" -> head.put("alg", "none");
            default -> {
            }
        }
        String input = b64(JSONObjectUtils.toJSONString(head).getBytes(StandardCharsets.UTF_8)) + "."
                + b64(JSONObjectUtils.toJSONString(claims).getBytes(StandardCharsets.UTF_8));
        byte[] data = input.getBytes(StandardCharsets.US_ASCII);
        byte[] signature = switch (how) {
            case "none" -> new byte[0];
            case "rs256" -> sign("SHA256withRSA", rsa1.getPrivate(), data);
            case "hs256-public-key" -> {
                Mac mac = Mac.getInstance("HmacSHA256");
                mac.init(new SecretKeySpec(pem(ec1.getPublic()).getBytes(StandardCharsets.US_ASCII), "HmacSHA256"));
                yield mac.doFinal(data);
            }
            case "es256-second" -> sign(ES256, ec2.getPrivate(), data);
            case "other-key" -> sign(ES256, other.getPrivate(), data);
            default -> sign(ES256, ec1.getPrivate(), data);
        };
        return input + "." + b64(signature);
    }

    // ------------------------------------------------------------------------------------------- conformance cases

    static Map<String, Object> loadCases() throws Exception {
        try (InputStream in = LocalEvents.class.getResourceAsStream("/conformance/events.json")) {
            return JSONObjectUtils.parse(new String(in.readAllBytes(), StandardCharsets.UTF_8));
        }
    }

    /** Replaces the placeholders of conformance/events.json (see its description). */
    Object resolve(Map<String, Object> doc, Object value, long now) {
        if (value instanceof String text) {
            Matcher m = NOW.matcher(text);
            if (m.matches()) {
                return now + (m.group(1) == null ? 0 : Long.parseLong(m.group(1)));
            }
            String appId = (String) doc.get("appId");
            return text.replace("$APPID", appId.toUpperCase(Locale.ROOT))
                    .replace("$appId", appId)
                    .replace("$tenantId", (String) doc.get("tenantId"))
                    .replace("$issuer", (String) doc.get("issuer"))
                    .replace("$kid2", kid2)
                    .replace("$kid", kid);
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

    /** An object member replaces the base member (events whole, never merged); null removes it. */
    @SuppressWarnings("unchecked")
    private Map<String, Object> merge(Map<String, Object> doc, Object base, Object changes, long now) {
        Map<String, Object> out = (Map<String, Object>) resolve(doc, base, now);
        if (changes instanceof Map<?, ?> map) {
            for (Map.Entry<String, Object> e : ((Map<String, Object>) resolve(doc, map, now)).entrySet()) {
                if (e.getValue() == null) {
                    out.remove(e.getKey());
                } else {
                    out.put(e.getKey(), e.getValue());
                }
            }
        }
        return out;
    }

    /** Builds the token of one conformance case. */
    String buildToken(Map<String, Object> doc, Map<String, Object> testCase, long now) throws Exception {
        if (testCase.containsKey("raw")) {
            return (String) testCase.get("raw");
        }
        Map<String, Object> header = merge(doc, doc.get("header"), testCase.get("header"), now);
        Map<String, Object> claims = merge(doc, doc.get("claims"), testCase.get("claims"), now);
        if (testCase.get("pad") instanceof Number pad) {
            claims.put("pad", "a".repeat(pad.intValue()));
        }
        String how = testCase.get("sign") instanceof String s ? s : "es256";
        String token = token(header, claims, how);
        if (Boolean.TRUE.equals(testCase.get("tamper"))) {
            String[] parts = token.split("\\.", -1);
            Map<String, Object> changed = new LinkedHashMap<>(claims);
            changed.put("seq", 1);
            parts[1] = b64(JSONObjectUtils.toJSONString(changed).getBytes(StandardCharsets.UTF_8));
            token = String.join(".", parts);
        }
        return token;
    }
}
