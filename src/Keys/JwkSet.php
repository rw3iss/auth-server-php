<?php

declare(strict_types=1);

namespace Rw3iss\AuthServer\Keys;

use Firebase\JWT\JWK;
use Firebase\JWT\Key;
use Rw3iss\AuthServer\Defaults;

/**
 * Picks the access-token keys out of a JWKS document.
 *
 * The auth-server's document also carries the RS256 key of its OIDC ID tokens.
 * An ID token is not an access token, so that key must never verify one.
 */
final class JwkSet
{
    /**
     * @param array<mixed> $jwks Decoded JWKS document.
     * @return list<array<string,mixed>> Only the usable ES256 signing keys.
     */
    public static function accessKeys(array $jwks): array
    {
        if (!isset($jwks['keys']) || !is_array($jwks['keys'])) {
            throw new \UnexpectedValueException('JWKS document has no "keys" list');
        }
        return array_values(array_filter($jwks['keys'], static fn (mixed $k): bool => is_array($k)
            && ($k['kty'] ?? null) === 'EC'
            && ($k['crv'] ?? null) === 'P-256'
            && ($k['alg'] ?? null) === Defaults::JWT_ALGORITHM_PUBLIC
            && ($k['use'] ?? null) === 'sig'
            && is_string($k['kid'] ?? null) && $k['kid'] !== ''
            && is_string($k['x'] ?? null) && is_string($k['y'] ?? null)));
    }

    /** @param list<array<string,mixed>> $keys */
    public static function find(array $keys, string $kid): ?Key
    {
        foreach ($keys as $jwk) {
            if ($jwk['kid'] === $kid) {
                try {
                    return JWK::parseKey($jwk, Defaults::JWT_ALGORITHM_PUBLIC);
                } catch (\Throwable) {
                    return null;
                }
            }
        }
        return null;
    }
}
