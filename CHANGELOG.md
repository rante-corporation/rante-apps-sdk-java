# Changelog

## 0.1.0 (unreleased)

- `RanteAppTokenVerifier`: checks Rante app access tokens as described in docs/tokens.md of rante-apps-sdk
  (signature from Rante Login's JWKS with key rotation and a refetch cooldown, `aud`, per-tenant `iss`,
  `exp` / `nbf` / `iat` with clock skew, `oid`, `idtyp`), with optional tenant and scope requirements. Thread-safe.
- `RanteAppPrincipal`, `RanteAppsException` (with `status()` and `wwwAuthenticate()`), `BearerToken`,
  `RanteApps.FRAME_ANCESTORS`.
- `RanteEventVerifier`: checks the lifecycle events Rante sends to an app's event endpoint as described in
  docs/events.md of rante-apps-sdk (ES256 Security Event Tokens: `typ` `secevent+jwt`, no `jku` / `x5u` / `jwk` /
  `x5c` / `crit` / `zip`, keys from Rante's event JWKS cached 10 minutes with a 30-second refetch limit, exact `iss`,
  `aud`, `iat` within 5 minutes and 60 seconds of skew, one `urn:rante:app-events:` event), with RFC 8935 error codes
  (`RanteEventException` with `err()`, `description()` and `body()`). Returns a `RanteAppEvent`;
  `RanteEventVerifier.challengeResponse` answers the `app.events.verify` challenge. Signatures are checked with
  `java.security` (`SHA256withECDSAinP1363Format`). Thread-safe.
- `RanteAppTokenVerifier` refuses a token with `typ` `secevent+jwt` (a lifecycle event) as `invalid_token`.
- Passes the shared conformance cases (conformance/tokens.json and conformance/events.json). Java 17+, on
  nimbus-jose-jwt 10.9.1.
- Example external app on the JDK HTTP server, with a `/rante/events` endpoint.
