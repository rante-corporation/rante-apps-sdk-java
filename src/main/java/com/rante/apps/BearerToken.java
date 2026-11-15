package com.rante.apps;

import java.util.regex.Matcher;
import java.util.regex.Pattern;

/** Reads bearer tokens from Authorization headers. */
public final class BearerToken {
    private static final Pattern BEARER = Pattern.compile("^Bearer +([A-Za-z0-9\\-._~+/]+=*)$", Pattern.CASE_INSENSITIVE);

    private BearerToken() {
    }

    /**
     * Returns the token of an Authorization header value ("Bearer &lt;token&gt;").
     *
     * @param header the header value, or null
     * @return the token, or null when there is none
     */
    public static String fromAuthorizationHeader(String header) {
        if (header == null) {
            return null;
        }
        Matcher m = BEARER.matcher(header.trim());
        return m.matches() ? m.group(1) : null;
    }
}
