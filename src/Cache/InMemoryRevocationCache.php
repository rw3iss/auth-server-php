<?php

declare(strict_types=1);

namespace Vendidit\Auth\Cache;

use Vendidit\Auth\Contracts\RevocationCache;

/**
 * In-process revocation cache for tests / single-replica dev. Not for prod.
 */
final class InMemoryRevocationCache implements RevocationCache
{
    /** @var array<string,string> */
    private array $data = [];

    public function exists(string $key): bool
    {
        return array_key_exists($key, $this->data);
    }

    public function get(string $key): ?string
    {
        return $this->data[$key] ?? null;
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
