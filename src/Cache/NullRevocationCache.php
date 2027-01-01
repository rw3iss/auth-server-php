<?php

declare(strict_types=1);

namespace Rw3iss\AuthServer\Cache;

use Rw3iss\AuthServer\Contracts\RevocationCache;

/**
 * No-op revocation cache. Use when Redis is unavailable or for environments
 * that prefer to skip the revocation check entirely. Matches the Go server's
 * NoOpTokenCache behavior.
 */
final class NullRevocationCache implements RevocationCache
{
    public function getMultiple(array $keys): array
    {
        return array_fill_keys($keys, null);
    }
}
