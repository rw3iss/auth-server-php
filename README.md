# vendidit/auth-server-php

📚 **Full documentation**: [docs.auth.vendidit.com](https://docs.auth.vendidit.com/auth-server-php/overview/)

Framework-agnostic PHP client for the [Vendidit auth-server][auth-server]. Validates user / service JWTs locally (no network hop per request), proxies stateful flows (login, refresh, SSO, 2FA, …) over HTTP, and exposes a typed `Principal` you can branch on.

Use this when you need server-side PHP code (raw FPM, Slim, Symfony, CLI scripts) to authenticate against the Vendidit platform. If you're on Laravel, install [`vendidit/auth-server-laravel`](../auth-server-laravel) instead — it depends on this package and adds the Guard / middleware / Facade glue.

## Install

```bash
composer require vendidit/auth-server-php guzzlehttp/guzzle http-interop/http-factory-guzzle
```

`guzzlehttp/guzzle` is the recommended PSR-18 client; any PSR-18 + PSR-17 combination works.

## Configure

Three values are mandatory:

```env
AUTH_SERVER_URL=https://auth.vendidit.com
JWT_ACCESS_SECRET=<the same secret the auth-server has>
AUTH_APP_CODE=your-app-code
```

## Use

```php
use GuzzleHttp\Client;
use GuzzleHttp\Psr7\HttpFactory;
use Vendidit\AuthServer\{AuthClient, Config};
use Vendidit\AuthServer\Http\HttpTransport;

$config = new Config(
    baseUrl:         getenv('AUTH_SERVER_URL'),
    appCode:         getenv('AUTH_APP_CODE'),
    jwtAccessSecret: getenv('JWT_ACCESS_SECRET'),
);

$factory = new HttpFactory();
$transport = new HttpTransport(
    config: $config,
    http: new Client(),
    requestFactory: $factory,
    streamFactory: $factory,
);

$client = AuthClient::build($config, $transport);

// 1. Verify a Bearer header on an incoming request — no network call.
$principal = $client->validateBearer($_SERVER['HTTP_AUTHORIZATION'] ?? null);
if ($principal === null || !$principal->isUser()) {
    http_response_code(401);
    exit;
}
// $principal->hasRole('seller'), $principal->hasPermission('orders:create'), etc.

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

Every method maps to one row in `auth-server/internal/api/routes/routes.go`. The class is the mirror-image of TS's `Flows` in [`@vendidit/auth-server-ts`](../auth-server-ts).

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

`Vendidit\AuthServer\Config` is named-arg constructed. Every option:

| Field | Default | Purpose |
|---|---|---|
| `baseUrl` | `http://localhost:8080` | Auth-server root (no API prefix). |
| `apiPrefix` | `/api/v1` | Matches `API_PREFIX` on the server. |
| `appCode` | `null` | Sent as `app_code` on login/register; also forwarded as `X-App-Code`. |
| `httpTimeoutSeconds` | `10` | Per-request timeout. |
| `jwtAccessSecret` | `null` (required) | Shared HS256 secret. |
| `jwtAccessSecretPrevious` | `null` | Rotation slot. See "Secret rotation". |
| `jwtIssuer` | `ven-auth` | Matches `JWT_ISSUER`. |
| `jwtAudience` | `ven-platform` | Matches `JWT_AUDIENCE`. |
| `jwtLeewaySeconds` | `30` | Mirrors the Go server's parser leeway. |
| `checkRevocation` | `true` | Look up `auth:blacklist:{jti}`. |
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

### Secret rotation

Set `jwtAccessSecretPrevious` to the OLD secret when rolling in a new one. The validator tries the active secret first and falls back to the previous one **only on signature mismatch** — never on exp/aud/iss/parse errors. Matches `auth-server/internal/auth/jwt/service.go:parseWithRotation`. Clear the previous slot once the max-token-lifetime (7d, or 30d with `remember_me`) has elapsed.

### Custom HTTP client

`Vendidit\AuthServer\Contracts\Transport` is the port. The default is `HttpTransport` (PSR-18). For tests, use `Vendidit\AuthServer\Http\InMemoryTransport`:

```php
$transport = new InMemoryTransport();
$transport->on('POST', '/auth/login', ['user' => …, 'tokens' => …]);
$transport->onError('POST', '/auth/login', new InvalidCredentialsException());
```

### Custom revocation cache

`Vendidit\AuthServer\Contracts\RevocationCache` is the hot-path port. Three shipped impls:

- `NullRevocationCache` — disables the gate (relies on signature + exp only).
- `InMemoryRevocationCache` — single-process tests.
- `PsrSimpleCacheRevocationCache` — wraps any PSR-16 cache (Symfony, Laravel Cache, etc.).

For Redis specifically, wrap your Predis instance via a PSR-16 adapter (e.g. `symfony/cache` `Psr16Cache`) and pass it in. The keys read are owned by the Go server — `auth:blacklist:{jti}` and `auth:user_tv:{user_id}`.

### Session storage

`Vendidit\AuthServer\Contracts\SessionStore` is the per-request storage port. Shipped: `InMemorySessionStore` (default). Custom impls plug in cookie- or PHP-session-backed storage; the Laravel adapter provides one wired to Laravel's cookie jar.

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
├── Tokens/                 JwtValidator, SystemClock, FixedClock
├── Cache/                  NullRevocationCache, InMemoryRevocationCache, Psr16
├── Sessions/               InMemorySessionStore
└── Exceptions/             VenAuthException hierarchy (15 classes)
```

The same layout mirrors [`@vendidit/auth-server-ts`](../auth-server-ts) — the two cores can be operated as "the same library in two languages." TS uses kebab-case folders for idiomatic conformity; the conceptual class names are identical.

### JWT validation pipeline

```
extract Bearer  ─► JwtValidator
                   ├─ firebase/php-jwt HS256 decode
                   │   on signature-mismatch + previous-slot set → retry once
                   ├─ assert audience (== JWT_AUDIENCE)
                   ├─ assert issuer (== JWT_ISSUER)
                   ├─ reject token_type == 'refresh'
                   ├─ (optional) blacklist check on jti
                   ├─ (optional) user_tv gate (claim.tv < current → revoked)
                   └─ build UserPrincipal or ServicePrincipal
```

Cache lookups fail-open: a Redis outage logs the error and lets the token through on signature alone, matching the Go server's `NoOpTokenCache` behaviour.

### Refresh flow

When `authenticatedRequest()` sees a 401 it attempts one refresh under the current refresh token (read from `SessionStore`). On success it retries the original call with the new access token. On refresh failure the local session is cleared and the original 401 is re-thrown.

### Error envelope

Auth-server returns `{code, message, details?, request_id?}` for errors. `Vendidit\AuthServer\Http\ErrorMapper` translates (status, code) → typed exception. The message is for engineers; do not display verbatim to end users — use `getDetails()` for structured info.

### PKCE for SSO

`Flows::startSso()` always generates a PKCE verifier + S256 challenge, stores the verifier in the SessionStore keyed by the server-issued state, and posts the challenge to `/auth/sso/url`. The callback consumes the state atomically.

### Symmetry with the TS package

[`@vendidit/auth-server-ts`](../auth-server-ts) is the mirror-image core in TypeScript. Same conceptual classes (`AuthClient`, `Flows`, `JwtValidator`, `ErrorMapper`), same exception hierarchy, same port names. Use the TS README as the language-mirror reference.

</details>

<details>
<summary><strong>Testing the integration</strong></summary>

```bash
composer install
vendor/bin/phpunit
```

Unit tests cover the validator end-to-end (signature, rotation, audience, issuer, expiry, leeway, blacklist, tv gate, refresh-token rejection), the error mapper (every HTTP status + envelope shape), the `AuthClient` surface (login, refresh, logout, 401-refresh-retry, offline mode, 2FA response), and `Principal` construction from claims.

</details>

[auth-server]: https://github.com/Vendidit/auth-server
