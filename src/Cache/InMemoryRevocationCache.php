<?php

declare(strict_types=1);

namespace Rw3iss\AuthServer\Cache;

use Rw3iss\AuthServer\Contracts\RevocationCache;

/**
 * In-process revocation cache for tests / single-replica dev. Not for prod.
 */
final class InMemoryRevocationCache implements RevocationCache
{
    /** @var array<string,string> */
    private array $data = [];

    public function getMultiple(array $keys): array
    {
        $out = [];
        foreach ($keys as $key) {
            $out[$key] = $this->data[$key] ?? null;
        }
        return $out;
    }

    public function set(string $key, string $value): void
    {
        $this->data[$key] = $value;
    }

    public function delete(string $key): void
    {
        unset($this->data[$key]);
    }
}
