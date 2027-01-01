<?php

declare(strict_types=1);

namespace Rw3iss\AuthServer\Cache;

use Rw3iss\AuthServer\Contracts\RevocationCache;

/**
 * Reads the auth-server's keys straight from Redis with one MGET.
 *
 * Takes a phpredis or a Predis client, connected to the auth-server's Redis and
 * database, with no key prefix and no serializer.
 */
final class RedisRevocationCache implements RevocationCache
{
    /** @param \Redis|\Predis\ClientInterface $client */
    public function __construct(private readonly object $client)
    {
    }

    public function getMultiple(array $keys): array
    {
        $values = $this->client->mget($keys);
        if (!is_array($values)) {
            throw new \RuntimeException('MGET failed');
        }
        $out = [];
        foreach ($keys as $i => $key) {
            $value = $values[$i] ?? null;
            // phpredis reports an absent key as false, Predis as null.
            $out[$key] = $value === null || $value === false ? null : (string) $value;
        }
        return $out;
    }
}
