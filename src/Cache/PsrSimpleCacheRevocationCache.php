<?php

declare(strict_types=1);

namespace Vendidit\AuthServer\Cache;

use Psr\SimpleCache\CacheInterface;
use Vendidit\AuthServer\Contracts\RevocationCache;

/**
 * Wraps any PSR-16 cache (Symfony, Laravel Cache, Predis-via-adapter, etc.)
 * as a RevocationCache. Fail-open on backend errors so the hot path stays
 * available even when Redis is down — matches the Go server's behaviour.
 */
final class PsrSimpleCacheRevocationCache implements RevocationCache
{
    public function __construct(private readonly CacheInterface $cache)
    {
    }

    public function exists(string $key): bool
    {
        try {
            return $this->cache->has($key);
        } catch (\Throwable) {
            return false;
        }
    }

    public function get(string $key): ?string
    {
        try {
            $v = $this->cache->get($key);
        } catch (\Throwable) {
            return null;
        }
        if ($v === null) {
            return null;
        }
        return is_scalar($v) ? (string) $v : null;
    }
}
