<?php

declare(strict_types=1);

namespace Vendidit\AuthServer\Cache;

use Vendidit\AuthServer\Contracts\RevocationCache;

/**
 * No-op revocation cache. Use when Redis is unavailable or for environments
 * that prefer to skip the revocation check entirely. Matches the Go server's
 * NoOpTokenCache behaviour.
 */
final class NullRevocationCache implements RevocationCache
{
    public function exists(string $key): bool
    {
        return false;
    }

    public function get(string $key): ?string
    {
        return null;
    }
}
