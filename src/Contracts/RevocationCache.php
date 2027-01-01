<?php

declare(strict_types=1);

namespace Rw3iss\AuthServer\Contracts;

/**
 * Hot-path cache port for revocation lookups.
 *
 * Three keys are owned by the Go auth-server and read by us:
 *   - `auth:blacklist:{jti}`   — one access token was revoked
 *   - `auth:revoked_sid:{sid}` — one sign-in was ended (logout, session end)
 *   - `auth:user_tv:{user_id}` — per-user token-version
 *
 * One method on purpose: the validator asks for every key of a token at once,
 * so a request costs one round trip. Implement it with MGET, not with a loop.
 *
 * Implementations may throw when the backend is unreachable. The validator
 * logs that and accepts the token (fail-open, as the Go server does).
 */
interface RevocationCache
{
    /**
     * @param list<string> $keys
     * @return array<string,?string> Every requested key; null when it is absent.
     */
    public function getMultiple(array $keys): array;
}
