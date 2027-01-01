<?php

declare(strict_types=1);

namespace Rw3iss\AuthServer;

/**
 * Typed, immutable configuration for AuthClient.
 *
 * Fields map 1:1 to env vars documented in AUTH-PHP-LARAVEL-DESIGN §3.3.
 */
final class Config
{
    public function __construct(
        public readonly string $baseUrl = Defaults::BASE_URL,
        public readonly string $apiPrefix = Defaults::API_PREFIX,
        public readonly ?string $appCode = null,
        public readonly int $httpTimeoutSeconds = Defaults::HTTP_TIMEOUT_SECONDS,

        // JWT
        public readonly ?string $jwtAccessSecret = null,
        public readonly ?string $jwtAccessSecretPrevious = null,
        public readonly string $jwtIssuer = Defaults::JWT_ISSUER,
        public readonly string $jwtAudience = Defaults::JWT_AUDIENCE,
        public readonly int $jwtLeewaySeconds = Defaults::JWT_LEEWAY_SECONDS,

        // Cache / revocation
        public readonly bool $checkRevocation = true,
        public readonly bool $checkTokenVersion = true,

        // Session/cookie (browser-facing)
        public readonly string $sessionMode = 'bearer', // bearer|cookie
        public readonly string $cookieName = Defaults::COOKIE_NAME,
        public readonly ?string $cookieDomain = null,
        public readonly bool $cookieSecure = true,
        public readonly string $cookieSameSite = Defaults::COOKIE_SAME_SITE,
        public readonly string $csrfHeaderName = Defaults::CSRF_HEADER,
        public readonly int $refreshLockTtlSeconds = Defaults::REFRESH_LOCK_TTL_SECONDS,

        // SSO
        public readonly ?string $ssoCallbackUrl = null,
        public readonly bool $ssoPkceEnabled = true,

        // Observability / dev
        public readonly bool $enabled = true,

        // Public-key (ES256) validation. Set a URL, a document, or both.
        public readonly ?string $jwksUrl = null,
        /** @var array<mixed>|null Decoded JWKS document. */
        public readonly ?array $jwks = null,
        public readonly int $jwksCacheTtlSeconds = Defaults::JWKS_CACHE_TTL_SECONDS,
    ) {
    }

    /** Absolute base URL with API prefix, no trailing slash. */
    public function apiUrl(): string
    {
        return rtrim($this->baseUrl, '/') . '/' . ltrim($this->apiPrefix, '/');
    }

    /** Whether any key that can verify an access token is configured. */
    public function hasKeySource(): bool
    {
        return ($this->jwtAccessSecret ?? '') !== '' || ($this->jwksUrl ?? '') !== '' || $this->jwks !== null;
    }

    /** Build full endpoint URL. */
    public function endpoint(string $path): string
    {
        return $this->apiUrl() . '/' . ltrim($path, '/');
    }
}
