<?php

declare(strict_types=1);

namespace Rw3iss\AuthServer\Contracts;

use Firebase\JWT\Key;

/** Supplies the auth-server's ES256 public keys by key id. */
interface PublicKeySource
{
    /** The key for this `kid`, or null when it is unknown. Never throws. */
    public function find(string $kid): ?Key;
}
