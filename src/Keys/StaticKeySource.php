<?php

declare(strict_types=1);

namespace Rw3iss\AuthServer\Keys;

use Firebase\JWT\Key;
use Rw3iss\AuthServer\Contracts\PublicKeySource;

/** Keys from a JWKS document the application already holds. No network. */
final class StaticKeySource implements PublicKeySource
{
    /** @var list<array<string,mixed>> */
    private readonly array $keys;

    /** @param array<mixed> $jwks Decoded JWKS document. */
    public function __construct(array $jwks)
    {
        $this->keys = JwkSet::accessKeys($jwks);
        if ($this->keys === []) {
            throw new \InvalidArgumentException('JWKS holds no ES256 signing key');
        }
    }

    public function find(string $kid): ?Key
    {
        return JwkSet::find($this->keys, $kid);
    }
}
