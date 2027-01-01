<?php

declare(strict_types=1);

namespace Rw3iss\AuthServer;

use Psr\Log\LoggerInterface;
use Psr\Log\NullLogger;
use Rw3iss\AuthServer\Contracts\Clock;
use Rw3iss\AuthServer\Contracts\PublicKeySource;
use Rw3iss\AuthServer\Contracts\RevocationCache;
use Rw3iss\AuthServer\Contracts\SessionStore;
use Rw3iss\AuthServer\Contracts\TokenValidator;
use Rw3iss\AuthServer\Contracts\Transport;
use Rw3iss\AuthServer\Cache\NullRevocationCache;
use Rw3iss\AuthServer\Domain\AuthResponse;
use Rw3iss\AuthServer\Domain\Principal;
use Rw3iss\AuthServer\Domain\UserPrincipal;
use Rw3iss\AuthServer\Exceptions\OfflineModeException;
use Rw3iss\AuthServer\Exceptions\TokenExpiredException;
use Rw3iss\AuthServer\Exceptions\UnauthorizedException;
use Rw3iss\AuthServer\Exceptions\VenAuthException;
use Rw3iss\AuthServer\Keys\StaticKeySource;
use Rw3iss\AuthServer\Sessions\InMemorySessionStore;
use Rw3iss\AuthServer\Tokens\JwtValidator;
use Rw3iss\AuthServer\Tokens\SystemClock;

/**
 * Public facade for the auth-php package.
 *
 * Composes the ports (TokenValidator, Transport, SessionStore, Clock,
 * RevocationCache) into a small surface for app code. Mirrors the TS
 * reference `auth-client/src/core/auth-client.ts` in intent, adapted to
 * idiomatic PHP — no reactive snapshot, no cross-tab broadcast (PHP is
 * single-process per request).
 *
 * Typical use (server-side Laravel app):
 *
 *   $principal = $client->validateBearer($request->bearerToken());
 *   $user = $client->me($accessToken);
 *
 * Login / refresh / etc. go through the wrapped Transport and surface
 * typed Domain DTOs.
 */
final class AuthClient
{
    private ?Principal $currentPrincipal = null;

    public function __construct(
        public readonly Config $config,
        public readonly Transport $transport,
        public readonly TokenValidator $validator,
        public readonly SessionStore $session,
        public readonly Clock $clock,
        public readonly LoggerInterface $logger = new NullLogger(),
    ) {
    }

    /**
     * Convenience builder for use cases that don't want to manually compose
     * ports. The caller still passes a concrete Transport (PSR-18 is a hard
     * dep there). Clock + SessionStore default to in-memory. `Config::jwksUrl`
     * needs an HTTP client, so pass `keys` from KeySourceFactory with it.
     */
    public static function build(
        Config $config,
        Transport $transport,
        ?RevocationCache $revocationCache = null,
        ?SessionStore $session = null,
        ?Clock $clock = null,
        ?LoggerInterface $logger = null,
        ?PublicKeySource $keys = null,
    ): self {
        if (!$config->hasKeySource() && $keys === null) {
            throw new \InvalidArgumentException(
                'AuthClient::build requires a key source: Config::jwksUrl, Config::jwks or Config::jwtAccessSecret',
            );
        }
        if (($config->jwksUrl ?? '') !== '' && $keys === null) {
            throw new \InvalidArgumentException(
                'AuthClient::build cannot fetch Config::jwksUrl itself: pass keys: KeySourceFactory::fromConfig(...)',
            );
        }
        $validator = new JwtValidator(
            accessSecret: $config->jwtAccessSecret,
            accessSecretPrevious: $config->jwtAccessSecretPrevious,
            issuer: $config->jwtIssuer,
            audience: $config->jwtAudience,
            leewaySeconds: $config->jwtLeewaySeconds,
            cache: $revocationCache ?? new NullRevocationCache(),
            checkRevocation: $config->checkRevocation,
            checkTokenVersion: $config->checkTokenVersion,
            keys: $keys ?? ($config->jwks !== null ? new StaticKeySource($config->jwks) : null),
            logger: $logger ?? new NullLogger(),
        );
        return new self(
            config: $config,
            transport: $transport,
            validator: $validator,
            session: $session ?? new InMemorySessionStore(),
            clock: $clock ?? new SystemClock(),
            logger: $logger ?? new NullLogger(),
        );
    }

    /* ------------------------------------------------------------------
     * Hot path — local JWT validation
     * ------------------------------------------------------------------ */

    /**
     * Validate an access token (or service token) locally. Returns a typed
     * Principal. Throws TokenExpiredException / TokenInvalidException /
     * TokenRevokedException.
     */
    public function validateToken(string $jwt): Principal
    {
        $principal = $this->validator->validate($jwt);
        $this->currentPrincipal = $principal;
        return $principal;
    }

    /**
     * Validate an "Authorization: Bearer …" header. Returns null when the
     * header is missing or empty (lets the caller decide whether to 401).
     */
    public function validateBearer(?string $headerValue): ?Principal
    {
        if ($headerValue === null) {
            return null;
        }
        $trimmed = trim($headerValue);
        if ($trimmed === '') {
            return null;
        }
        // Strip the "Bearer" prefix (with or without a trailing token payload).
        if (preg_match('/^Bearer\s*(.*)$/i', $trimmed, $m)) {
            $trimmed = trim($m[1]);
        }
        if ($trimmed === '') {
            return null;
        }
        return $this->validateToken($trimmed);
    }

    public function currentPrincipal(): ?Principal
    {
        return $this->currentPrincipal;
    }

    public function setCurrentPrincipal(?Principal $principal): void
    {
        $this->currentPrincipal = $principal;
    }

    /* ------------------------------------------------------------------
     * Stateful flows — proxied to auth-server
     * ------------------------------------------------------------------ */

    /**
     * Password login (POST /auth/login). Returns the AuthResponse. When the
     * server requires 2FA, AuthResponse::$requiresTwoFactor is true and
     * $tokens is null — the caller prompts for code and resubmits.
     *
     * @param array{
     *   organizationId?:string|null,
     *   rememberMe?:bool,
     *   twoFactorCode?:string|null,
     *   appCode?:string|null,
     * } $opts
     */
    public function login(string $email, string $password, array $opts = []): AuthResponse
    {
        $this->assertOnline('login');
        $body = [
            'email' => $email,
            'password' => $password,
        ];
        if (!empty($opts['organizationId'])) {
            $body['organization_id'] = (string) $opts['organizationId'];
        }
        if (!empty($opts['rememberMe'])) {
            $body['remember_me'] = true;
        }
        if (!empty($opts['twoFactorCode'])) {
            $body['two_factor_code'] = (string) $opts['twoFactorCode'];
        }
        $appCode = $opts['appCode'] ?? $this->config->appCode;
        if ($appCode !== null && $appCode !== '') {
            $body['app_code'] = $appCode;
        }

        try {
            $raw = $this->transport->request('POST', '/auth/login', $body);
        } catch (\Rw3iss\AuthServer\Exceptions\TwoFactorRequiredException $e) {
            // Bubble as a normal response so callers can prompt the user.
            // Server returned 401 with requires_2fa:true. We synthesize the
            // response from the exception's parsed body details.
            return AuthResponse::fromArray(array_merge(
                ['requires_2fa' => true],
                $e->getDetails(),
            ));
        }
        $response = AuthResponse::fromArray($raw);
        if ($response->tokens !== null) {
            $this->session->writeTokens($response->tokens);
        }
        return $response;
    }

    /**
     * Refresh access + refresh tokens (POST /auth/refresh). Returns the new
     * AuthResponse. Optional context fields switch the active org / app
     * without forcing a fresh password login.
     *
     * @param array{organizationId?:string|null,appCode?:string|null} $opts
     */
    public function refresh(?string $refreshToken = null, array $opts = []): AuthResponse
    {
        $this->assertOnline('refresh');
        $refresh = $refreshToken ?? $this->session->readRefreshToken();
        if ($refresh === null || $refresh === '') {
            throw new UnauthorizedException('no refresh token available');
        }
        $body = ['refresh_token' => $refresh];
        if (!empty($opts['organizationId'])) {
            $body['organization_id'] = (string) $opts['organizationId'];
        }
        if (!empty($opts['appCode'])) {
            $body['app_code'] = (string) $opts['appCode'];
        }

        // /auth/refresh answers with the bare token pair, unlike /auth/login,
        // which nests it under `tokens`. Callers get one shape.
        $raw = $this->transport->request('POST', '/auth/refresh', $body);
        $response = AuthResponse::fromArray(isset($raw['access_token']) ? ['tokens' => $raw] : $raw);
        if ($response->tokens !== null) {
            $this->session->writeTokens($response->tokens);
        }
        return $response;
    }

    /**
     * Logout the current session (POST /auth/logout). Best-effort: clears
     * the local SessionStore even if the server call fails — the access
     * token reaches natural exp regardless. Authenticated endpoint
     * (auth-server AUDIT 1.23) so the access token is attached.
     */
    public function logout(): void
    {
        $access = $this->session->readAccessToken();
        $refresh = $this->session->readRefreshToken();
        if ($refresh !== null && $refresh !== '') {
            try {
                $this->transport->request(
                    method: 'POST',
                    path: '/auth/logout',
                    body: ['refresh_token' => $refresh],
                    accessToken: $access,
                );
            } catch (\Throwable $e) {
                $this->logger->warning('logout request failed; clearing locally', [
                    'error' => $e->getMessage(),
                ]);
            }
        }
        $this->session->clear();
        $this->currentPrincipal = null;
    }

    /**
     * Logout-all: revoke every refresh token + bump per-user token-version
     * (POST /auth/logout/all). After this call, every outstanding access
     * token for the user is invalid cross-replica within ~one cache TTL.
     */
    public function logoutAll(): void
    {
        $access = $this->session->readAccessToken();
        if ($access === null || $access === '') {
            throw new UnauthorizedException('logoutAll requires an active session');
        }
        try {
            $this->transport->request(
                method: 'POST',
                path: '/auth/logout/all',
                body: null,
                accessToken: $access,
            );
        } finally {
            $this->session->clear();
            $this->currentPrincipal = null;
        }
    }

    /**
     * GET /auth/me — current user as a server-authoritative payload.
     *
     * @return array<string,mixed>
     */
    public function me(?string $accessToken = null): array
    {
        $this->assertOnline('me');
        $access = $accessToken ?? $this->session->readAccessToken();
        if ($access === null || $access === '') {
            throw new UnauthorizedException('me requires an access token');
        }
        return $this->transport->request('GET', '/auth/me', null, [], $access);
    }

    /**
     * Register a new user (POST /auth/register).
     *
     * @param array<string,mixed> $payload Body fields per the server's RegisterRequest DTO
     */
    public function register(array $payload): AuthResponse
    {
        $this->assertOnline('register');
        if (!isset($payload['app_code']) && $this->config->appCode !== null) {
            $payload['app_code'] = $this->config->appCode;
        }
        $raw = $this->transport->request('POST', '/auth/register', $payload);
        $response = AuthResponse::fromArray($raw);
        if ($response->tokens !== null) {
            $this->session->writeTokens($response->tokens);
        }
        return $response;
    }

    /**
     * Authenticated request helper. Issues the call with the current access
     * token; on 401, attempts ONE refresh + ONE retry (mirrors auth-client
     * autoRetryOn401). Returns the decoded body.
     *
     * @param array<string,mixed>|null $body
     * @param array<string,string>    $headers
     * @return array<string,mixed>
     */
    public function authenticatedRequest(string $method, string $path, ?array $body = null, array $headers = []): array
    {
        $this->assertOnline('authenticatedRequest');
        $access = $this->session->readAccessToken();
        if ($access === null || $access === '') {
            throw new UnauthorizedException('no access token available');
        }
        try {
            return $this->transport->request($method, $path, $body, $headers, $access);
        } catch (UnauthorizedException|TokenExpiredException $e) {
            $refresh = $this->session->readRefreshToken();
            if ($refresh === null || $refresh === '') {
                throw $e;
            }
            try {
                $response = $this->refresh($refresh);
            } catch (VenAuthException) {
                $this->session->clear();
                $this->currentPrincipal = null;
                throw $e;
            }
            $newAccess = $response->tokens?->accessToken;
            if ($newAccess === null || $newAccess === '') {
                $this->session->clear();
                throw $e;
            }
            return $this->transport->request($method, $path, $body, $headers, $newAccess);
        }
    }

    /* ------------------------------------------------------------------
     * Read-state convenience
     * ------------------------------------------------------------------ */

    /**
     * The current session's access token, or null when there isn't one.
     *
     * Convenience for host apps (esp. the SSO bridge) that need to forward
     * the logged-in user's token to a sibling Rw3iss API — e.g.
     * your orders API client. Reads from the configured SessionStore;
     * in pure bearer-token mode (no session) the token lives on the request,
     * not here, so this returns null — read it from the guard/Authorization
     * header in that case.
     */
    public function accessToken(): ?string
    {
        return $this->session->readAccessToken();
    }

    public function isAuthenticated(): bool
    {
        if (!$this->config->enabled) {
            return false;
        }
        $token = $this->session->readAccessToken();
        if ($token === null || $token === '') {
            return false;
        }
        try {
            $principal = $this->validator->validate($token);
        } catch (VenAuthException) {
            return false;
        }
        $this->currentPrincipal = $principal;
        return true;
    }

    public function currentUser(): ?UserPrincipal
    {
        $p = $this->currentPrincipal;
        return $p instanceof UserPrincipal ? $p : null;
    }

    /* ------------------------------------------------------------------
     * Sub-flows (thin wrappers around Transport)
     * ------------------------------------------------------------------ */

    public function flows(): Flows
    {
        return new Flows($this);
    }

    private function assertOnline(string $operation): void
    {
        if (!$this->config->enabled) {
            throw new OfflineModeException($operation);
        }
    }
}
