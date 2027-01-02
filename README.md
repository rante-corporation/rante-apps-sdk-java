# Rante Apps server SDK for Java

Check, on your server, the access tokens your Rante app's frontend gets from
[`Rante.getAccessToken()`](https://github.com/rante-corporation/rante-apps-sdk/tree/main/packages/sdk), and find out
who and which tenant each request is for; and check the [lifecycle events](#lifecycle-events) Rante sends your app.
Built on [Nimbus JOSE+JWT](https://connect2id.com/products/nimbus-jose-jwt). Java 17 or later.

What a token contains and what is checked: [docs/tokens.md](https://github.com/rante-corporation/rante-apps-sdk/blob/main/docs/tokens.md).
The same checks, error codes and test cases exist for [Node.js](https://github.com/rante-corporation/rante-apps-sdk-node),
[Python](https://github.com/rante-corporation/rante-apps-sdk-python), [.NET](https://github.com/rante-corporation/rante-apps-sdk-dotnet),
[Go](https://github.com/rante-corporation/rante-apps-sdk-go) and [PHP](https://github.com/rante-corporation/rante-apps-sdk-php).

Status: 0.1.0. Rante's hosting of apps is being built to this design; tokens are issued once it is live.

## Install

Not published to Maven Central yet: install it from a clone into your local repository, then depend on it.

```bash
git clone https://github.com/rante-corporation/rante-apps-sdk-java
cd rante-apps-sdk-java
./mvnw install
```

```xml
<dependency>
  <groupId>com.rante</groupId>
  <artifactId>rante-apps-sdk</artifactId>
  <version>0.1.0</version>
</dependency>
```

## Use

```java
import com.rante.apps.BearerToken;
import com.rante.apps.RanteAppPrincipal;
import com.rante.apps.RanteAppTokenVerifier;
import com.rante.apps.RanteAppsException;

// One verifier per app, created once: it caches Rante Login's signing keys and is thread-safe.
RanteAppTokenVerifier verifier = RanteAppTokenVerifier.builder(System.getenv("RANTE_CLIENT_ID")).build();

try {
    String token = BearerToken.fromAuthorizationHeader(request.getHeader("Authorization"));
    RanteAppPrincipal principal = verifier.verify(token == null ? "" : token);
    principal.userId();   // the person (oid)
    principal.tenantId(); // the customer's tenant (tid)
    principal.scopes();   // what the tenant granted, e.g. [user.read, tenant.read, auth.token]
} catch (RanteAppsException error) {
    // answer error.status(), with error.wwwAuthenticate() as the WWW-Authenticate header when it is not null
}
```

Your pages should send `Content-Security-Policy: frame-ancestors https://portal.rante.com`
(`RanteApps.FRAME_ANCESTORS`) so that only Rante can frame them.

## Options

| Builder method | Default | |
|---|---|---|
| `builder(clientId)` | (required) | Your app's Application (client) ID. |
| `tenants(List)` | any tenant | Accept tokens of these tenants only (`tenant_not_allowed` otherwise). |
| `requiredScopes(List)` | none | Scopes every token must have (`insufficient_scope` otherwise). |
| `extraAudiences(List)` | none | Audiences accepted besides the client ID, such as `api://{clientId}`. |
| `authority(String)` | `https://login.rante.com` | http is accepted for localhost only, for tests. |
| `clockSkew(Duration)` | 60 seconds | Clock difference tolerated for `exp`, `nbf` and `iat`. |
| `algorithms(List)` | `[RS256]` | `RS256` and `ES256` are supported. |
| `timeout(Duration)` | 5 seconds | For each request to Rante Login. |
| `jwksCooldown(Duration)` | 30 seconds | Minimum time between two key fetches (an unknown `kid` triggers one). |
| `jwksMaxAge(Duration)` | 10 minutes | How long fetched keys are used before they are fetched again. |
| `httpClient(HttpClient)` | a new client | For proxies or tests. |

## The principal

`RanteAppPrincipal` is a record: `userId()` (oid), `tenantId()` (tid), `subject()` (sub: stable, different for every
app), `name()`, `username()` (preferred_username), `email()`, `appId()` (your client ID), `authorizedParty()` (azp),
`scopes()` (from scp), `roles()`, `issuedAt()`, `expiresAt()`, `issuer()` and `claims()` (every claim, read-only).

## Errors

`verify` throws the unchecked `RanteAppsException` with `code()` one of `missing_token`, `invalid_token`,
`token_expired` (401), `tenant_not_allowed`, `insufficient_scope` (403), `discovery_failed`, `network_error` (503) or
`invalid_configuration` (500). `status()` is that HTTP status and `wwwAuthenticate()` the header value to send with
it (or `null`).

`verify` refuses a lifecycle event (a token with `typ` `secevent+jwt`) as `invalid_token`: those go to
`RanteEventVerifier`.

## Lifecycle events

Rante tells your app what happens to it (installed, turned off, uninstalled, ...) by POSTing a signed Security Event
Token to the event endpoint you register. What each event carries:
[docs/events.md](https://github.com/rante-corporation/rante-apps-sdk/blob/main/docs/events.md).

```java
import com.rante.apps.RanteAppEvent;
import com.rante.apps.RanteApps;
import com.rante.apps.RanteEventException;
import com.rante.apps.RanteEventVerifier;

// One verifier per app, created once: it caches Rante's event signing keys and is thread-safe.
RanteEventVerifier events = RanteEventVerifier.builder(System.getenv("RANTE_CLIENT_ID")).build();

// POST /rante/events; the body is the token, at most 64 KiB.
try {
    RanteAppEvent event = events.verify(body);
    if (RanteApps.VERIFY_EVENT_TYPE.equals(event.type())) {
        // answer 200 with RanteEventVerifier.challengeResponse(event): {"challenge": "..."}
    } else {
        // retries and resends carry the same event.id(): act once, then answer 202
        // event.type(), event.tenantId(), event.sequence(), event.occurredAt(), event.data()
    }
} catch (RanteEventException error) {
    // answer 400 with error.body(): {"err": "invalid_request", "description": "..."}
}
```

`RanteAppEvent` is a record: `id()` (jti), `type()` (such as `app.uninstalled`, without `urn:rante:app-events:`),
`tenantId()` (tid), `sequence()` (seq), `issuedAt()` (iat), `occurredAt()` (toe) and `data()` (the event's JSON object,
read-only).

| Builder method | Default | |
|---|---|---|
| `builder(appId)` | (required) | Your app's Application (client) ID: events for another app are refused. |
| `jwksUrl(String)` | `https://api.rante.com/api/v1/app-events/keys` | http is accepted for localhost only, for tests. |
| `issuer(String)` | `https://api.rante.com/app-events` | The exact `iss` of every event. |
| `maxAge(Duration)` | 300 seconds | How long after `iat` an event is accepted. |
| `clockSkew(Duration)` | 60 seconds | How far in the future an `iat` is tolerated. |
| `timeout(Duration)` | 5 seconds | For each key fetch. |
| `httpClient(HttpClient)` | a new client | For proxies or tests. |
| `clock(Clock)` | the system clock | For tests. |

Keys are kept 10 minutes; an unknown `kid` fetches them again at most once every 30 seconds. `verify` throws the
unchecked `RanteEventException` with `err()`, the RFC 8935 code to answer with in a 400 (`invalid_request`,
`invalid_key`, `authentication_failed`, `invalid_issuer` or `invalid_audience`), `description()`, and `body()`, the
JSON object to send. A failed key fetch is `invalid_key`, so Rante delivers the event again later.

## Example

[examples/httpserver](examples/httpserver) is a complete external app on the JDK's HTTP server: a page that asks
Rante for a token, an `/api/me` endpoint that checks it, and `/rante/events`, which receives the app's lifecycle
events.

```bash
./mvnw install
cd examples/httpserver
RANTE_CLIENT_ID=<your-app-id> ../../mvnw -q compile exec:java
```

Rante opens external apps from an `https://` address, so register the server behind one in
[manifest.json](examples/httpserver/manifest.json).

## Tests

```bash
./mvnw verify
```

`src/test/resources/conformance/tokens.json` and `src/test/resources/conformance/events.json` are copies of
[conformance/tokens.json](https://github.com/rante-corporation/rante-apps-sdk/blob/main/conformance/tokens.json) and
[conformance/events.json](https://github.com/rante-corporation/rante-apps-sdk/blob/main/conformance/events.json): the
cases every server SDK passes. The tests sign them with keys generated for the run and serve those keys from a local
stand-in for Rante Login and Rante's event keys; nothing leaves the machine.

## License

[MIT](LICENSE). Report security problems privately through this repository's Security tab.
