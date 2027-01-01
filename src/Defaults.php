<?php

declare(strict_types=1);

namespace Rw3iss\AuthServer;

/**
 * Static default values mirroring auth-server defaults.
 *
 * Source: auth-server/internal/config/config.go and auth-server/CLAUDE.md §Ports/env.
 */
final class Defaults
{
    public const BASE_URL = 'http://localhost:8080';
    public const API_PREFIX = '/api/v1';

    public const JWT_ISSUER = 'ven-auth';
    public const JWT_AUDIENCE = 'ven-platform';
    public const JWT_LEEWAY_SECONDS = 30;        // matches parserLeeway in jwt/service.go
    public const JWT_ALGORITHM = 'HS256';        // shared secret
    public const JWT_ALGORITHM_PUBLIC = 'ES256'; // private key on the auth-server only

    public const JWKS_PATH = '/.well-known/jwks.json'; // at the root, not under API_PREFIX
    public const JWKS_CACHE_TTL_SECONDS = 600;
    public const JWKS_COOLDOWN_SECONDS = 30;

    public const HTTP_TIMEOUT_SECONDS = 10;

    public const REFRESH_LOCK_TTL_SECONDS = 10;

    public const COOKIE_NAME = 'vauth_session';
    public const COOKIE_SAME_SITE = 'Lax';
    public const CSRF_HEADER = 'X-CSRF-Token';

    public const CACHE_KEY_BLACKLIST = 'auth:blacklist:';
    public const CACHE_KEY_REVOKED_SID = 'auth:revoked_sid:';
    public const CACHE_KEY_USER_TV = 'auth:user_tv:';

    public const TOKEN_TYPE_ACCESS = 'access';
    public const TOKEN_TYPE_REFRESH = 'refresh';
    public const TOKEN_TYPE_SERVICE = 'service';
}
