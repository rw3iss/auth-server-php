# rw3iss/auth-server-php

📚 **Full documentation**: [auth-docs.rw3iss.com](https://auth-docs.rw3iss.com/auth-server-php/overview/)

Framework-agnostic PHP client for the [Rw3iss auth-server][auth-server]. Validates user / service JWTs locally (no network hop per request), proxies stateful flows (login, refresh, SSO, 2FA, …) over HTTP, and exposes a typed `Principal` you can branch on.

Use this when you need server-side PHP code (raw FPM, Slim, Symfony, CLI scripts) to authenticate against the Rw3iss platform. If you're on Laravel, install [`rw3iss/auth-server-laravel`](../auth-server-laravel) instead — it depends on this package and adds the Guard / middleware / Facade glue.

## Install

```bash
composer require rw3iss/auth-server-php guzzlehttp/guzzle http-interop/http-factory-guzzle
```

`guzzlehttp/guzzle` is the recommended PSR-18 client; any PSR-18 + PSR-17 combination works.

## Configure

Three values are mandatory:

```env
AUTH_SERVER_URL=https://auth.rw3iss.com
AUTH_JWKS_URL=https://auth.rw3iss.com/.well-known/jwks.json
AUTH_APP_CODE=your-app-code
```

An auth-server that still signs with HS256 publishes no access-token key. Set `jwtAccessSecret` for it instead; see [Signing keys](#signing-keys).

## Use

```php
use GuzzleHttp\Client;
use GuzzleHttp\Psr7\HttpFactory;
use Rw3iss\AuthServer\{AuthClient, Config};
use Rw3iss\AuthServer\Http\HttpTransport;
use Rw3iss\AuthServer\Keys\KeySourceFactory;

$config = new Config(
    baseUrl: getenv('AUTH_SERVER_URL'),
    appCode: getenv('AUTH_APP_CODE'),
    jwksUrl: getenv('AUTH_JWKS_URL'),
);

$factory = new HttpFactory();
$transport = new HttpTransport(
    config: $config,
    http: new Client(),
    requestFactory: $factory,
    streamFactory: $factory,
);

// $cache is any PSR-16 cache. Without one, every request fetches the keys.
$keys = KeySourceFactory::fromConfig($config, new Client(['timeout' => 3]), $factory, $cache);
$client = AuthClient::build($config, $transport, keys: $keys);

// 1. Verify a Bearer header on an incoming request — no network call.
$principal = $client->validateBearer($_SERVER['HTTP_AUTHORIZATION'] ?? null);
if ($principal === null || !$principal->isUser()) {
    http_response_code(401);
    exit;
}
// $principal->hasRole('org_manager'), $principal->hasPermission('orders:create'), etc.

// 2. Login (PHP-mediated server-rendered form).
$resp = $client->login('alice@example.com', 'hunter2', ['rememberMe' => true]);
if ($resp->requiresTwoFactor) {
    // Prompt for TOTP and re-call with ['twoFactorCode' => '123456'].
}
$accessToken = $resp->tokens->accessToken;
```

For the extended endpoint surface (password reset, SSO, 2FA, sessions, admin, m2m), use `$client->flows()`.

<details>
<summary><strong>Full API surface</strong></summary>

### `AuthClient`

| Method | Purpose |
|---|---|
| `validateBearer(?string)` | Strip `Bearer ` and validate locally; returns `Principal\|null`. |
| `validateToken(string)` | Validate a raw JWT; throws on expired / invalid / revoked. |
| `login(email, password, opts)` | POST `/auth/login`. Returns `AuthResponse`. |
| `refresh(refreshToken?, opts)` | POST `/auth/refresh`. Family-aware rotation. |
| `logout()` | POST `/auth/logout` + clear local session. |
| `logoutAll()` | POST `/auth/logout/all` (bumps user token-version). |
| `me()` | GET `/auth/me`. |
| `register(payload)` | POST `/auth/register`. |
| `authenticatedRequest(method, path, body?)` | One-shot request with 401-refresh-retry. |
| `isAuthenticated()` / `currentUser()` / `currentPrincipal()` | Read-state convenience. |
| `flows()` | Accessor for the extended endpoint surface (below). |

### `Flows` (under `$client->flows()`)

| Group | Methods |
|---|---|
| Password | `requestPasswordReset`, `completePasswordReset`, `changePassword` |
| Email verification | `verifyEmail`, `resendVerification` |
| TOTP 2FA | `setupTwoFactor`, `enableTwoFactor`, `disableTwoFactor` |
| Sessions | `listSessions`, `terminateSession` |
| Memberships | `myApps`, `myOrgs` |
| SSO (PKCE always-on) | `startSso`, `completeSso`, `ssoProviders` |
| Admin | `validateTokenRemote`, `lookupUsers`, `bulkImport`, `checkEmail`, `adminSetPassword`, `impersonate`, `hardDeleteUser`, `registerPermissions` |
| M2M | `clientCredentialsGrant` |

Every method maps to one row in `auth-server/internal/api/routes/routes.go`. The class is the mirror-image of TS's `Flows` in [`@rw3iss/auth-server-ts`](../auth-server-ts).

### Typed exception hierarchy

Every non-2xx response maps to a subclass of `VenAuthException` via `ErrorMapper`. All subclasses carry `serverCode` + `details` from the server envelope.

```
VenAuthException                 (abstract base)
├─ TokenInvalidException         401 · TOKEN_INVALID
├─ TokenExpiredException         401 · TOKEN_EXPIRED
├─ TokenRevokedException         401 · TOKEN_REVOKED
├─ InvalidCredentialsException   401 · INVALID_CREDENTIALS
├─ TwoFactorRequiredException    401 · REQUIRES_2FA
├─ UnauthorizedException         401 · (catch-all)
├─ ForbiddenException            403
├─ NotFoundException             404
├─ ConflictException             409 · incl. serverCode `LEGACY_MIGRATION_CONFLICT`
├─ ValidationException           400
├─ RateLimitedException          429   (carries retryAfterSeconds, scope)
├─ ServerException               5xx
├─ NetworkException              transport failure
└─ OfflineModeException          Config::enabled === false
```

</details>

<details>
<summary><strong>Advanced configuration</strong></summary>

`Rw3iss\AuthServer\Config` is named-arg constructed. Every option:

| Field | Default | Purpose |
|---|---|---|
| `baseUrl` | `http://localhost:8080` | Auth-server root (no API prefix). |
| `apiPrefix` | `/api/v1` | Matches `API_PREFIX` on the server. |
| `appCode` | `null` | Sent as `app_code` on login/register; also forwarded as `X-App-Code`. |
| `httpTimeoutSeconds` | `10` | Per-request timeout. |
| `jwksUrl` | `null` | `{auth-server}/.well-known/jwks.json` (root, not under `apiPrefix`). Needs `KeySourceFactory`. |
| `jwks` | `null` | The JWKS document itself, decoded. Used before `jwksUrl`. |
| `jwksCacheTtlSeconds` | `600` | How long the fetched keys are used before a refetch. |
| `jwtAccessSecret` | `null` | Shared HS256 secret. Only for an auth-server that signs with HS256. |
| `jwtAccessSecretPrevious` | `null` | Rotation slot. See "Secret rotation". |
| `jwtIssuer` | `ven-auth` | Matches `JWT_ISSUER`. |
| `jwtAudience` | `ven-platform` | Matches `JWT_AUDIENCE`. |
| `jwtLeewaySeconds` | `30` | Mirrors the Go server's parser leeway. |
| `checkRevocation` | `true` | Look up `auth:blacklist:{jti}` (one token) and `auth:revoked_sid:{sid}` (one sign-in). |
| `checkTokenVersion` | `true` | Look up `auth:user_tv:{user_id}` for logout-all propagation. |
| `meCacheTtlSeconds` | `30` | Per-user `/auth/me` cache TTL (consumers may use). |
| `sessionMode` | `bearer` | `bearer` or `cookie`. |
| `cookieName` | `vauth_session` | When `sessionMode=cookie`. |
| `cookieDomain` / `cookieSecure` / `cookieSameSite` | — / `true` / `Lax` | Cookie attributes. |
| `csrfHeaderName` | `X-CSRF-Token` | Header to compare against the per-session token. |
| `refreshLockTtlSeconds` | `10` | Refresh-rotation mutex TTL. |
| `ssoCallbackUrl` | `null` | The PHP app's callback path. |
| `ssoPkceEnabled` | `true` | Always-on PKCE for defense-in-depth. |
| `enabled` | `true` | Master switch; `false` makes flow methods throw `OfflineModeException`. |

### Signing keys

At least one key source is required. The algorithm in the token selects the source, and each algorithm works only when its source is set:

| Token `alg` | Verified with | Refused when |
|---|---|---|
| `ES256` | The public key with the token's `kid`, from `jwks` or `jwksUrl` | No key source, or the `kid` is unknown after a refetch |
| `HS256` | `jwtAccessSecret`, then `jwtAccessSecretPrevious` | No secret is set |
| anything else | — | Always |

`RemoteKeySource` refetches when its copy is older than `jwksCacheTtlSeconds` or a token names an unknown `kid`, at most once in 30 seconds. If the refetch fails, it keeps the old keys. With no keys at all, tokens are refused.

**Change from HS256 to ES256:** set both `jwksUrl` and `jwtAccessSecret`, switch the auth-server to `JWT_SIGNING_METHOD=ES256`, wait until the last HS256 token has expired, then **remove `jwtAccessSecret`**. Until it is removed, whoever holds the secret can mint tokens this app accepts.

### Secret rotation (HS256)

Set `jwtAccessSecretPrevious` to the OLD secret when rolling in a new one. The validator tries the active secret first and falls back to the previous one **only on signature mismatch** — never on exp/aud/iss/parse errors. Matches `auth-server/internal/auth/jwt/service.go:parseWithRotation`. Clear the previous slot once the max-token-lifetime (7d, or 30d with `remember_me`) has elapsed.

### Custom HTTP client

`Rw3iss\AuthServer\Contracts\Transport` is the port. The default is `HttpTransport` (PSR-18). For tests, use `Rw3iss\AuthServer\Http\InMemoryTransport`:

```php
$transport = new InMemoryTransport();
$transport->on('POST', '/auth/login', ['user' => …, 'tokens' => …]);
$transport->onError('POST', '/auth/login', new InvalidCredentialsException());
```

### Custom revocation cache

`Rw3iss\AuthServer\Contracts\RevocationCache` is the hot-path port. Shipped implementations:

- `NullRevocationCache` — disables the gate (relies on signature + exp only).
- `InMemoryRevocationCache` — single-process tests.
- `RedisRevocationCache` — takes a phpredis or Predis client. Use this for Redis.
- `PsrSimpleCacheRevocationCache` — wraps a PSR-16 cache that reads raw Redis keys. `symfony/cache` does not qualify: it refuses `:` in a key and serializes values.

The port has one method, `getMultiple(array $keys)`, and the validator calls it once per token. The Go server owns the keys: `auth:blacklist:{jti}`, `auth:revoked_sid:{sid}` and `auth:user_tv:{user_id}`. The client must use the auth-server's Redis and database number, with no key prefix and no serializer.

### Session storage

`Rw3iss\AuthServer\Contracts\SessionStore` is the per-request storage port. Shipped: `InMemorySessionStore` (default). Custom impls plug in cookie- or PHP-session-backed storage; the Laravel adapter provides one wired to Laravel's cookie jar.

### Service principals + m2m

`Flows::clientCredentialsGrant($clientId, $clientSecret, $scopes)` exchanges m2m credentials for a service-principal access token (`token_type: "service"`). The `JwtValidator` validates incoming service tokens identically — the returned principal is a `ServicePrincipal` with `clientId` + `scopes`.

</details>

<details>
<summary><strong>Architecture &amp; internals</strong></summary>

### Directory layout

```
src/
├── AuthClient.php          Façade
├── Flows.php               Extended endpoint surface
├── Config.php              Typed options
├── Defaults.php            Static defaults
├── Contracts/              Port interfaces (Transport, RevocationCache, ...)
├── Domain/                 Principals + DTOs
├── Http/                   HttpTransport (PSR-18), InMemoryTransport, ErrorMapper
├── Keys/                   JWKS key sources (static, remote, chain) + factory
├── Tokens/                 JwtValidator, SystemClock, FixedClock
├── Cache/                  NullRevocationCache, InMemoryRevocationCache, Redis, PSR-16
├── Sessions/               InMemorySessionStore
└── Exceptions/             VenAuthException hierarchy (15 classes)
```

The same layout mirrors [`@rw3iss/auth-server-ts`](../auth-server-ts) — the two cores can be operated as "the same library in two languages." TS uses kebab-case folders for idiomatic conformity; the conceptual class names are identical.

### JWT validation pipeline

```
extract Bearer  ─► JwtValidator
                   ├─ ES256 → public key by kid
                   │  HS256 → shared secret (previous slot on signature mismatch)
                   ├─ assert audience (== JWT_AUDIENCE)
                   ├─ assert issuer (== JWT_ISSUER)
                   ├─ reject token_type == 'refresh'
                   ├─ (optional) revocation, one cache call:
                   │    jti blacklisted · sid ended · claim.tv < user_tv
                   └─ build UserPrincipal or ServicePrincipal
```

Cache lookups fail-open: a Redis outage logs the error and lets the token through on signature alone, as the Go server does. Key lookups fail closed.

### Refresh flow

When `authenticatedRequest()` sees a 401 it attempts one refresh under the current refresh token (read from `SessionStore`). On success it retries the original call with the new access token. On refresh failure the local session is cleared and the original 401 is re-thrown.

### Error envelope

Auth-server returns `{code, message, details?, request_id?}` for errors. `Rw3iss\AuthServer\Http\ErrorMapper` translates (status, code) → typed exception. The message is for engineers; do not display verbatim to end users — use `getDetails()` for structured info.

### PKCE for SSO

`Flows::startSso()` always generates a PKCE verifier + S256 challenge, stores the verifier in the SessionStore keyed by the server-issued state, and posts the challenge to `/auth/sso/url`. The callback consumes the state atomically.

### Symmetry with the TS package

[`@rw3iss/auth-server-ts`](../auth-server-ts) is the mirror-image core in TypeScript. Same conceptual classes (`AuthClient`, `Flows`, `JwtValidator`, `ErrorMapper`), same exception hierarchy, same port names. Use the TS README as the language-mirror reference.

</details>

<details>
<summary><strong>Testing the integration</strong></summary>

```bash
composer install
vendor/bin/phpunit
```

Unit tests cover the validator end-to-end (signature, rotation, audience, issuer, expiry, leeway, blacklist, ended sign-in, tv gate, one bulk lookup, ES256 keys, algorithm confusion, JWKS caching, refresh-token rejection), the error mapper (every HTTP status + envelope shape), the `AuthClient` surface (login, refresh, logout, 401-refresh-retry, offline mode, 2FA response), and `Principal` construction from claims.

</details>

[auth-server]: https://github.com/rw3iss/auth-server
