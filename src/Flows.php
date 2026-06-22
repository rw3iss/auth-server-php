<?php

declare(strict_types=1);

namespace Vendidit\AuthServer;

use Vendidit\AuthServer\Domain\AuthResponse;
use Vendidit\AuthServer\Exceptions\UnauthorizedException;

/**
 * Aggregator of HTTP flows that don't belong on the AuthClient main
 * surface. One thin method per auth-server endpoint, all wired through
 * the client's Transport + SessionStore.
 *
 * Endpoint map (auth-server/internal/api/routes/routes.go):
 *   - password reset / change   → /auth/password/*
 *   - email verification        → /auth/verify-email*
 *   - 2FA enroll / enable / off → /auth/2fa/*
 *   - sessions list / terminate → /auth/sessions*
 *   - my apps / my orgs         → /me/apps, /me/orgs
 *   - SSO providers / url / etc → /auth/sso/*
 *   - admin                     → /admin/*, /auth/check-email, /auth/admin/set-password
 *   - validate (server-side)    → /auth/validate
 */
final class Flows
{
    public function __construct(private readonly AuthClient $client)
    {
    }

    /* -------- Password lifecycle -------- */

    public function requestPasswordReset(string $email, ?string $appCode = null): void
    {
        $body = ['email' => $email];
        $code = $appCode ?? $this->client->config->appCode;
        if ($code !== null && $code !== '') {
            $body['app_code'] = $code;
        }
        $this->client->transport->request('POST', '/auth/password/reset-request', $body);
    }

    public function completePasswordReset(string $token, string $newPassword): void
    {
        $this->client->transport->request('POST', '/auth/password/reset', [
            'token' => $token,
            'new_password' => $newPassword,
        ]);
    }

    public function changePassword(string $current, string $new): void
    {
        $access = $this->requireAccessToken();
        $this->client->transport->request(
            method: 'POST',
            path: '/auth/password/change',
            body: ['current_password' => $current, 'new_password' => $new],
            accessToken: $access,
        );
    }

    /* -------- Email verification -------- */

    public function verifyEmail(string $token): void
    {
        $this->client->transport->request('POST', '/auth/verify-email', ['token' => $token]);
    }

    public function resendVerification(string $email, ?string $appCode = null): void
    {
        $body = ['email' => $email];
        $code = $appCode ?? $this->client->config->appCode;
        if ($code !== null && $code !== '') {
            $body['app_code'] = $code;
        }
        $this->client->transport->request('POST', '/auth/verify-email/resend', $body);
    }

    /* -------- TOTP 2FA -------- */

    /** @return array<string,mixed> */
    public function setupTwoFactor(): array
    {
        $access = $this->requireAccessToken();
        return $this->client->transport->request('POST', '/auth/2fa/setup', null, [], $access);
    }

    public function enableTwoFactor(string $code): void
    {
        $access = $this->requireAccessToken();
        $this->client->transport->request(
            method: 'POST',
            path: '/auth/2fa/enable',
            body: ['code' => $code],
            accessToken: $access,
        );
    }

    public function disableTwoFactor(string $password, string $code): void
    {
        $access = $this->requireAccessToken();
        $this->client->transport->request(
            method: 'POST',
            path: '/auth/2fa/disable',
            body: ['password' => $password, 'code' => $code],
            accessToken: $access,
        );
    }

    /* -------- Sessions -------- */

    /** @return array<string,mixed> */
    public function listSessions(): array
    {
        $access = $this->requireAccessToken();
        return $this->client->transport->request('GET', '/auth/sessions', null, [], $access);
    }

    public function terminateSession(string $sessionId): void
    {
        $access = $this->requireAccessToken();
        $this->client->transport->request('DELETE', '/auth/sessions/' . rawurlencode($sessionId), null, [], $access);
    }

    /* -------- Memberships -------- */

    /** @return array<string,mixed> */
    public function myApps(): array
    {
        $access = $this->requireAccessToken();
        return $this->client->transport->request('GET', '/me/apps', null, [], $access);
    }

    /** @return array<string,mixed> */
    public function myOrgs(): array
    {
        $access = $this->requireAccessToken();
        return $this->client->transport->request('GET', '/me/orgs', null, [], $access);
    }

    /* -------- SSO (PKCE) -------- */

    /**
     * Step 1: get the provider auth URL. Stores a PKCE verifier per state.
     *
     * @return array{auth_url:string,state:string,code_verifier:string}
     */
    public function startSso(string $provider, string $redirectUrl, ?string $organizationId = null, ?string $inviteCode = null): array
    {
        $verifier = self::pkceVerifier();
        $challenge = self::pkceChallenge($verifier);

        $body = [
            'provider' => $provider,
            'redirect_url' => $redirectUrl,
            'code_challenge' => $challenge,
            'code_challenge_method' => 'S256',
        ];
        if ($organizationId !== null && $organizationId !== '') {
            $body['organization_id'] = $organizationId;
        }
        if ($inviteCode !== null && $inviteCode !== '') {
            $body['invite_code'] = $inviteCode;
        }
        $raw = $this->client->transport->request('POST', '/auth/sso/url', $body);
        $state = (string) ($raw['state'] ?? '');
        $authUrl = (string) ($raw['auth_url'] ?? '');
        if ($state === '' || $authUrl === '') {
            throw new \RuntimeException('sso/url returned an unexpected shape');
        }
        $this->client->session->writeSsoState($state, [
            'verifier' => $verifier,
            'redirect_url' => $redirectUrl,
        ]);
        return [
            'auth_url' => $authUrl,
            'state' => $state,
            'code_verifier' => $verifier,
        ];
    }

    /**
     * Step 2/3: complete the SSO callback. The server returns either
     * {auth_code, expires_in} (PKCE branch) or {user, tokens, ...}. We
     * handle both — when PKCE auth_code is returned we POST /auth/sso/exchange
     * with the stored verifier and persist the resulting tokens.
     */
    public function completeSso(string $provider, string $code, string $state): AuthResponse
    {
        $stored = $this->client->session->consumeSsoState($state);
        $callbackBody = [
            'provider' => $provider,
            'code' => $code,
            'state' => $state,
        ];
        $raw = $this->client->transport->request('POST', '/auth/sso/callback', $callbackBody);

        if (isset($raw['auth_code']) && is_string($raw['auth_code'])) {
            $verifier = is_array($stored) ? (string) ($stored['verifier'] ?? '') : '';
            if ($verifier === '') {
                throw new \RuntimeException('SSO exchange: missing PKCE verifier for this state');
            }
            $raw = $this->client->transport->request('POST', '/auth/sso/exchange', [
                'auth_code' => $raw['auth_code'],
                'code_verifier' => $verifier,
            ]);
        }
        $response = AuthResponse::fromArray($raw);
        if ($response->tokens !== null) {
            $this->client->session->writeTokens($response->tokens);
        }
        return $response;
    }

    /** @return array<string,mixed> */
    public function ssoProviders(): array
    {
        return $this->client->transport->request('GET', '/auth/sso/providers');
    }

    /* -------- Admin / service-only -------- */

    /**
     * Validate a token at the server (fallback when shared secret unavailable).
     *
     * @return array<string,mixed>
     */
    public function validateTokenRemote(string $token): array
    {
        return $this->client->transport->request('POST', '/auth/validate', ['token' => $token]);
    }

    /**
     * Bulk user lookup (system_admin / super_admin only).
     *
     * @param list<string> $emails
     * @param list<string> $ids
     * @return array<string,mixed>
     */
    public function lookupUsers(array $emails = [], array $ids = [], ?string $serviceToken = null): array
    {
        $access = $serviceToken ?? $this->requireAccessToken();
        $body = [];
        if ($emails !== []) {
            $body['emails'] = array_values($emails);
        }
        if ($ids !== []) {
            $body['ids'] = array_values($ids);
        }
        return $this->client->transport->request(
            method: 'POST',
            path: '/admin/users/lookup',
            body: $body,
            accessToken: $access,
        );
    }

    /**
     * Bulk-import users with pre-hashed passwords (system_admin only).
     *
     * Hashes are stored verbatim — bcrypt values verify on the normal login
     * path immediately, so existing passwords keep working with no reset. The
     * server upserts idempotently by (namespace, email) and returns a per-row
     * status + the resulting uid, so the caller can backfill its own foreign
     * key (e.g. a local users.ven_user_id). Max 500 rows per request.
     *
     * @param list<array<string,mixed>> $users Each row: {email, password_hash,
     *        hash_algo?, first_name?, last_name?, namespace_tags?, metadata?}.
     * @param array{app_code?:string,default_namespace?:string,update?:bool} $opts
     * @return array<string,mixed> {created, updated, skipped, errored, rows[]}
     */
    public function bulkImport(array $users, array $opts = [], ?string $serviceToken = null): array
    {
        $access = $serviceToken ?? $this->requireAccessToken();
        $body = ['users' => array_values($users)];
        if (isset($opts['app_code'])) {
            $body['app_code'] = $opts['app_code'];
        }
        if (isset($opts['default_namespace'])) {
            $body['default_namespace'] = $opts['default_namespace'];
        }
        if (isset($opts['update'])) {
            $body['update'] = (bool) $opts['update'];
        }
        return $this->client->transport->request(
            method: 'POST',
            path: '/admin/users/bulk-import',
            body: $body,
            accessToken: $access,
        );
    }

    public function checkEmail(string $email, ?string $serviceToken = null): bool
    {
        $access = $serviceToken ?? $this->requireAccessToken();
        $resp = $this->client->transport->request(
            method: 'POST',
            path: '/auth/check-email',
            body: ['email' => $email],
            accessToken: $access,
        );
        return (bool) ($resp['exists'] ?? false);
    }

    public function adminSetPassword(string $userId, string $newPassword, ?string $serviceToken = null): void
    {
        $access = $serviceToken ?? $this->requireAccessToken();
        $this->client->transport->request(
            method: 'POST',
            path: '/auth/admin/set-password',
            body: ['user_id' => $userId, 'new_password' => $newPassword],
            accessToken: $access,
        );
    }

    public function impersonate(string $targetUserId, string $reason): AuthResponse
    {
        $access = $this->requireAccessToken();
        $raw = $this->client->transport->request(
            method: 'POST',
            path: '/admin/users/' . rawurlencode($targetUserId) . '/impersonate',
            body: ['reason' => $reason],
            accessToken: $access,
        );
        $response = AuthResponse::fromArray($raw);
        if ($response->tokens !== null) {
            $this->client->session->writeTokens($response->tokens);
        }
        return $response;
    }

    public function hardDeleteUser(string $userId, string $reason): void
    {
        $access = $this->requireAccessToken();
        $this->client->transport->request(
            method: 'DELETE',
            path: '/admin/users/' . rawurlencode($userId) . '/hard',
            body: ['reason' => $reason],
            accessToken: $access,
        );
    }

    /**
     * Register a service's permission catalog slice (system_admin only).
     *
     * @param list<array<string,mixed>> $permissions
     * @return array<string,mixed>
     */
    public function registerPermissions(string $service, array $permissions, ?string $serviceToken = null): array
    {
        $access = $serviceToken ?? $this->requireAccessToken();
        return $this->client->transport->request(
            method: 'POST',
            path: '/admin/permissions/register',
            body: ['service' => $service, 'permissions' => $permissions],
            accessToken: $access,
        );
    }

    /* -------- M2M client_credentials -------- */

    /**
     * Exchange client credentials for a service-principal access token
     * (POST /oauth/token). Returns the raw {access_token, token_type,
     * expires_in, expires_at, scope} envelope.
     *
     * @param list<string> $scopes
     * @return array<string,mixed>
     */
    public function clientCredentialsGrant(string $clientId, string $clientSecret, array $scopes = []): array
    {
        $body = [
            'grant_type' => 'client_credentials',
            'client_id' => $clientId,
            'client_secret' => $clientSecret,
        ];
        if ($scopes !== []) {
            $body['scope'] = implode(' ', $scopes);
        }
        // Note: /oauth/token is at the server root, NOT under /api/v1.
        // We bypass Config::endpoint() by issuing a relative path; the
        // Transport prepends the api prefix unconditionally — so we
        // accept the api-prefixed path here and let operators set it
        // via auth-server's API_PREFIX if they front the endpoint
        // differently. The auth-server registers /oauth/token at root
        // (routes.go); deployments typically rewrite at the load
        // balancer or call the server-host directly.
        return $this->client->transport->request('POST', '/oauth/token', $body);
    }

    /* -------- helpers -------- */

    private function requireAccessToken(): string
    {
        $token = $this->client->session->readAccessToken();
        if ($token === null || $token === '') {
            throw new UnauthorizedException('this operation requires an active access token');
        }
        return $token;
    }

    /** RFC 7636 §4.1 — 43..128 chars of unreserved URL-safe random. */
    public static function pkceVerifier(): string
    {
        $bytes = random_bytes(48);
        return rtrim(strtr(base64_encode($bytes), '+/', '-_'), '=');
    }

    /** RFC 7636 §4.2 — BASE64URL(SHA256(verifier)). */
    public static function pkceChallenge(string $verifier): string
    {
        $hash = hash('sha256', $verifier, true);
        return rtrim(strtr(base64_encode($hash), '+/', '-_'), '=');
    }
}
