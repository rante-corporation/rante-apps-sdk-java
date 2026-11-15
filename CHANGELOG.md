# Changelog

## 0.1.0 (unreleased)

- `RanteAppTokenVerifier`: checks Rante app access tokens as described in docs/tokens.md of rante-apps-sdk
  (signature from Rante Login's JWKS with key rotation and a refetch cooldown, `aud`, per-tenant `iss`,
  `exp` / `nbf` / `iat` with clock skew, `oid`, `idtyp`), with optional tenant and scope requirements. Thread-safe.
- `RanteAppPrincipal`, `RanteAppsException` (with `status()` and `wwwAuthenticate()`), `BearerToken`,
  `RanteApps.FRAME_ANCESTORS`.
- Passes the shared conformance cases (conformance/tokens.json). Java 17+, on nimbus-jose-jwt 10.9.1.
- Example external app on the JDK HTTP server.
