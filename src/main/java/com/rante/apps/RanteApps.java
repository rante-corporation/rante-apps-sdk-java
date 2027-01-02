package com.rante.apps;

/** Constants of the Rante Apps server SDK. */
public final class RanteApps {
    /** The SDK version. */
    public static final String VERSION = "0.1.0";

    /** Rante Login, which issues app access tokens. */
    public static final String DEFAULT_AUTHORITY = "https://login.rante.com";

    /** The Content-Security-Policy directive an external app's pages send so that only Rante can frame them. */
    public static final String FRAME_ANCESTORS = "frame-ancestors https://portal.rante.com";

    /** Where Rante publishes the keys that sign lifecycle events. */
    public static final String DEFAULT_EVENTS_JWKS_URL = "https://api.rante.com/api/v1/app-events/keys";

    /** The iss of every lifecycle event. */
    public static final String DEFAULT_EVENTS_ISSUER = "https://api.rante.com/app-events";

    /** The prefix of every event type in a lifecycle event's events claim; {@link RanteAppEvent#type()} is the rest. */
    public static final String EVENT_TYPE_PREFIX = "urn:rante:app-events:";

    /** The type of the event Rante sends to check an event endpoint; answer it with {@link RanteEventVerifier#challengeResponse}. */
    public static final String VERIFY_EVENT_TYPE = "app.events.verify";

    /** The longest lifecycle event token accepted, in characters. */
    public static final int MAX_EVENT_TOKEN_LENGTH = 65536;

    private RanteApps() {
    }
}
