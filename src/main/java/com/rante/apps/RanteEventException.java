package com.rante.apps;

import java.util.LinkedHashMap;
import java.util.Map;

/** A refused lifecycle event, with the RFC 8935 error code (err) to answer with, in a 400 response. */
public final class RanteEventException extends RuntimeException {
    private static final long serialVersionUID = 1L;

    private final String err;

    /** Creates the exception. */
    public RanteEventException(String err, String description) {
        this(err, description, null);
    }

    /** Creates the exception with a cause. */
    public RanteEventException(String err, String description, Throwable cause) {
        super(description, cause);
        this.err = err;
    }

    /** invalid_request, invalid_key, authentication_failed, invalid_issuer or invalid_audience. */
    public String err() {
        return err;
    }

    /** A short description of the problem, for the sender. */
    public String description() {
        return getMessage();
    }

    /** The HTTP status to answer with: 400. */
    public int status() {
        return 400;
    }

    /** The JSON body of the 400 answer: {"err": ..., "description": ...}. */
    public Map<String, String> body() {
        Map<String, String> body = new LinkedHashMap<>();
        body.put("err", err);
        body.put("description", getMessage());
        return body;
    }
}
