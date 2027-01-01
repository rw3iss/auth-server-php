<?php

declare(strict_types=1);

namespace Rw3iss\AuthServer\Cache;

use Psr\SimpleCache\CacheInterface;
use Rw3iss\AuthServer\Contracts\RevocationCache;

/**
 * Wraps a PSR-16 cache as a RevocationCache.
 *
 * The cache must read RAW Redis keys: no key prefix, no value serialization,
 * and it must accept `:` in a key. PSR-16 reserves that character, so strict
 * implementations (symfony/cache) refuse these keys; use RedisRevocationCache
 * there.
 */
final class PsrSimpleCacheRevocationCache implements RevocationCache
{
    public function __construct(private readonly CacheInterface $cache)
    {
    }

    public function getMultiple(array $keys): array
    {
        $out = array_fill_keys($keys, null);
        foreach ($this->cache->getMultiple($keys) as $key => $value) {
            $out[$key] = is_scalar($value) ? (string) $value : null;
        }
        return $out;
    }
}
