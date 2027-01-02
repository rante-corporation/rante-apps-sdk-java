package com.rante.apps.example;

import com.nimbusds.jose.util.JSONObjectUtils;
import com.rante.apps.BearerToken;
import com.rante.apps.RanteAppEvent;
import com.rante.apps.RanteAppPrincipal;
import com.rante.apps.RanteAppTokenVerifier;
import com.rante.apps.RanteApps;
import com.rante.apps.RanteAppsException;
import com.rante.apps.RanteEventException;
import com.rante.apps.RanteEventVerifier;
import com.sun.net.httpserver.HttpExchange;
import com.sun.net.httpserver.HttpServer;

import java.io.IOException;
import java.io.InputStream;
import java.io.OutputStream;
import java.net.InetSocketAddress;
import java.nio.charset.StandardCharsets;
import java.time.Duration;
import java.time.Instant;
import java.util.Arrays;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.concurrent.ConcurrentHashMap;
import java.util.concurrent.Executors;

/**
 * An external Rante app on the JDK's HTTP server: the page gets an access token from Rante and calls /api/me, which
 * checks it with the Rante Apps server SDK. POST /rante/events receives the app's lifecycle events.
 *   RANTE_CLIENT_ID=&lt;your app's client ID&gt; mvn -q compile exec:java
 */
public final class ExampleServer {
    private static final Map<String, String> FILES = Map.of(
            "/app.js", "text/javascript; charset=utf-8",
            "/style.css", "text/css; charset=utf-8",
            "/rante-sdk.js", "text/javascript; charset=utf-8");

    /**
     * Event IDs (jti) already handled, kept 7 days: Rante retries a delivery and can resend an event, always with the
     * same ID. A real app keeps them in its database.
     */
    private static final Map<String, Instant> SEEN = new ConcurrentHashMap<>();
    private static final Duration SEEN_FOR = Duration.ofDays(7);

    private ExampleServer() {
    }

    public static void main(String[] args) throws IOException {
        String clientId = System.getenv("RANTE_CLIENT_ID");
        if (clientId == null || clientId.isEmpty()) {
            System.err.println("Set RANTE_CLIENT_ID to your app's Application (client) ID.");
            System.exit(1);
        }
        String tenants = System.getenv("RANTE_TENANTS");
        int port = Integer.parseInt(System.getenv().getOrDefault("PORT", "3000"));

        // One verifier for the whole process: it caches Rante Login's signing keys and is thread-safe.
        RanteAppTokenVerifier verifier = RanteAppTokenVerifier.builder(clientId)
                .tenants(tenants == null ? List.of() : Arrays.stream(tenants.split(",")).map(String::trim).toList())
                .build();
        // The same for lifecycle events: it caches Rante's event signing keys.
        RanteEventVerifier events = RanteEventVerifier.builder(clientId).build();
        String index = resource("/public/index.html").replace("__RANTE_CLIENT_ID__", verifier.clientId());

        HttpServer server = HttpServer.create(new InetSocketAddress("127.0.0.1", port), 0);
        server.setExecutor(Executors.newFixedThreadPool(8));
        server.createContext("/", exchange -> {
            try {
                exchange.getResponseHeaders().set("X-Content-Type-Options", "nosniff");
                exchange.getResponseHeaders().set("Referrer-Policy", "strict-origin-when-cross-origin");
                String path = exchange.getRequestURI().getPath();
                if ("/rante/events".equals(path)) {
                    if ("POST".equals(exchange.getRequestMethod())) {
                        events(exchange, events);
                    } else {
                        exchange.sendResponseHeaders(405, -1);
                    }
                    return;
                }
                if (!"GET".equals(exchange.getRequestMethod())) {
                    exchange.sendResponseHeaders(405, -1);
                    return;
                }
                if ("/".equals(path)) {
                    // Only Rante may frame the app; everything else loads from this server.
                    exchange.getResponseHeaders().set("Content-Security-Policy",
                            RanteApps.FRAME_ANCESTORS + "; default-src 'self'; object-src 'none'; base-uri 'none'");
                    send(exchange, 200, "text/html; charset=utf-8", index);
                } else if ("/api/me".equals(path)) {
                    me(exchange, verifier);
                } else if (FILES.containsKey(path)) {
                    send(exchange, 200, FILES.get(path), resource("/public" + path));
                } else {
                    send(exchange, 404, "text/plain; charset=utf-8", "Not found");
                }
            } finally {
                exchange.close();
            }
        });
        server.start();
        System.out.println("External app example on http://localhost:" + port);
        System.out.println("Rante opens external apps from an https address: put this server behind one and register it in manifest.json.");
    }

    private static void me(HttpExchange exchange, RanteAppTokenVerifier verifier) throws IOException {
        exchange.getResponseHeaders().set("Cache-Control", "no-store");
        Map<String, Object> body = new LinkedHashMap<>();
        try {
            String token = BearerToken.fromAuthorizationHeader(exchange.getRequestHeaders().getFirst("Authorization"));
            RanteAppPrincipal p = verifier.verify(token == null ? "" : token);
            body.put("userId", p.userId());
            body.put("tenantId", p.tenantId());
            body.put("name", p.name());
            body.put("username", p.username());
            body.put("scopes", p.scopes());
            body.put("expiresAt", p.expiresAt().toString());
            send(exchange, 200, "application/json; charset=utf-8", JSONObjectUtils.toJSONString(body));
        } catch (RanteAppsException error) {
            if (error.wwwAuthenticate() != null) {
                exchange.getResponseHeaders().set("WWW-Authenticate", error.wwwAuthenticate());
            }
            body.put("error", error.code());
            body.put("message", error.getMessage());
            send(exchange, error.status(), "application/json; charset=utf-8", JSONObjectUtils.toJSONString(body));
        }
    }

    private static void events(HttpExchange exchange, RanteEventVerifier events) throws IOException {
        byte[] body;
        try (InputStream in = exchange.getRequestBody()) {
            // At most 64 KiB (plus one byte, so that a longer body is refused as too large).
            body = in.readNBytes(RanteApps.MAX_EVENT_TOKEN_LENGTH + 1);
        }
        RanteAppEvent event;
        try {
            event = events.verify(new String(body, StandardCharsets.US_ASCII));
            if (RanteApps.VERIFY_EVENT_TYPE.equals(event.type())) {
                send(exchange, 200, "application/json; charset=utf-8", JSONObjectUtils.toJSONString(RanteEventVerifier.challengeResponse(event)));
                return;
            }
        } catch (RanteEventException error) {
            send(exchange, error.status(), "application/json; charset=utf-8", JSONObjectUtils.toJSONString(error.body()));
            return;
        }
        Instant now = Instant.now();
        SEEN.values().removeIf(seenAt -> seenAt.isBefore(now.minus(SEEN_FOR)));
        if (SEEN.putIfAbsent(event.id(), now) == null) { // not a repeat of an event already handled
            try {
                handle(event);
            } catch (RuntimeException e) {
                SEEN.remove(event.id()); // Rante delivers it again later
                throw e;
            }
        }
        exchange.sendResponseHeaders(202, -1);
    }

    /** Act on the event here: for example, stop work for the tenant on app.turned_off. */
    private static void handle(RanteAppEvent event) {
        System.out.println("Event " + event.type() + " #" + event.sequence() + " for tenant " + event.tenantId() + ": " + event.data());
    }

    private static void send(HttpExchange exchange, int status, String contentType, String text) throws IOException {
        byte[] data = text.getBytes(StandardCharsets.UTF_8);
        exchange.getResponseHeaders().set("Content-Type", contentType);
        exchange.sendResponseHeaders(status, data.length);
        try (OutputStream out = exchange.getResponseBody()) {
            out.write(data);
        }
    }

    private static String resource(String name) throws IOException {
        try (InputStream in = ExampleServer.class.getResourceAsStream(name)) {
            if (in == null) {
                throw new IOException("Missing resource " + name);
            }
            return new String(in.readAllBytes(), StandardCharsets.UTF_8);
        }
    }
}
