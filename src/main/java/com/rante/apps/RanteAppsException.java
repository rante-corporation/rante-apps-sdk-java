package com.rante.apps;

import java.util.List;
import java.util.Map;

/** Every failure, with a stable code (docs/tokens.md) and the HTTP status to answer with. */
public final class RanteAppsException extends RuntimeException {
    private static final long serialVersionUID = 1L;

    private static final Map<String, Integer> STATUS = Map.of(
            "missing_token", 401,
            "invalid_token", 401,
            "token_expired", 401,
            "tenant_not_allowed", 403,
            "insufficient_scope", 403,
            "discovery_failed", 503,
            "network_error", 503,
            "invalid_configuration", 500);

    private final String code;
    private final transient List<String> requiredScopes;

    /** Creates the exception. */
    public RanteAppsException(String code, String message) {
        this(code, message, List.of(), null);
    }

    /** Creates the exception with the scopes the verifier requires (for insufficient_scope) and a cause. */
    public RanteAppsException(String code, String message, List<String> requiredScopes, Throwable cause) {
        super(message, cause);
        this.code = code;
        this.requiredScopes = requiredScopes == null ? List.of() : List.copyOf(requiredScopes);
    }

    /** missing_token, invalid_token, token_expired, tenant_not_allowed, insufficient_scope, discovery_failed, network_error or invalid_configuration. */
    public String code() {
        return code;
    }

    /** The HTTP status to answer with. */
    public int status() {
        return STATUS.getOrDefault(code, 500);
    }

    /** The scopes the verifier requires (for insufficient_scope). */
    public List<String> requiredScopes() {
        return requiredScopes;
    }

    /** The WWW-Authenticate header value for this error (RFC 6750), or null. */
    public String wwwAuthenticate() {
        switch (code) {
            case "missing_token":
                return "Bearer";
            case "invalid_token":
            case "token_expired":
                return "Bearer error=\"invalid_token\", error_description=\"" + headerText(getMessage()) + "\"";
            case "insufficient_scope":
                return "Bearer error=\"insufficient_scope\", scope=\"" + headerText(String.join(" ", requiredScopes)) + "\"";
            default:
                return null;
        }
    }

    private static String headerText(String value) {
        StringBuilder out = new StringBuilder(value.length());
        for (char c : value.toCharArray()) {
            if (c == '"' || c == '\\') {
                out.append('\'');
            } else if (c < ' ' || c > '~') {
                out.append(' ');
            } else {
                out.append(c);
            }
        }
        return out.toString();
    }
}
