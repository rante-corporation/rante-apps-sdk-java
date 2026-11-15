package com.rante.apps;

import java.time.Instant;
import java.util.List;
import java.util.Map;

/**
 * Who a verified token is for.
 *
 * @param userId the person's object ID in the tenant (oid)
 * @param tenantId the tenant (tid)
 * @param subject the person's subject for this app (sub): stable, different for every app; may be null
 * @param name the display name; may be null
 * @param username preferred_username; may be null
 * @param email email; may be null
 * @param appId your client ID
 * @param authorizedParty azp: the client that asked for the token on the person's behalf; may be null
 * @param scopes the permissions the tenant granted (scp)
 * @param roles roles
 * @param issuedAt iat; may be null
 * @param expiresAt exp
 * @param issuer iss
 * @param claims every claim of the token, as JSON values
 */
public record RanteAppPrincipal(
        String userId,
        String tenantId,
        String subject,
        String name,
        String username,
        String email,
        String appId,
        String authorizedParty,
        List<String> scopes,
        List<String> roles,
        Instant issuedAt,
        Instant expiresAt,
        String issuer,
        Map<String, Object> claims) {
}
