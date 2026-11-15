package com.rante.apps;

/** Constants of the Rante Apps server SDK. */
public final class RanteApps {
    /** The SDK version. */
    public static final String VERSION = "0.1.0";

    /** Rante Login, which issues app access tokens. */
    public static final String DEFAULT_AUTHORITY = "https://login.rante.com";

    /** The Content-Security-Policy directive an external app's pages send so that only Rante can frame them. */
    public static final String FRAME_ANCESTORS = "frame-ancestors https://portal.rante.com";

    private RanteApps() {
    }
}
