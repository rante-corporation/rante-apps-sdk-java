package com.rante.apps;

import java.time.Instant;
import java.util.Map;

/**
 * A verified lifecycle event.
 *
 * @param id the event ID (jti): the same on every retry and resend, so use it to skip repeats
 * @param type the event type without urn:rante:app-events:, such as app.uninstalled
 * @param tenantId the customer's tenant (tid), in lower case
 * @param sequence the event's position among the events of this installation (seq); 0 for app.events.* events
 * @param issuedAt when Rante signed this delivery (iat)
 * @param occurredAt when the change happened (toe)
 * @param data the event's data, as JSON values (read-only)
 */
public record RanteAppEvent(
        String id,
        String type,
        String tenantId,
        long sequence,
        Instant issuedAt,
        Instant occurredAt,
        Map<String, Object> data) {
}
