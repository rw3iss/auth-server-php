<?php

declare(strict_types=1);

namespace Rw3iss\AuthServer\Keys;

use Psr\Http\Client\ClientInterface;
use Psr\Http\Message\RequestFactoryInterface;
use Psr\Log\LoggerInterface;
use Psr\Log\NullLogger;
use Psr\SimpleCache\CacheInterface;
use Rw3iss\AuthServer\Config;
use Rw3iss\AuthServer\Contracts\PublicKeySource;

/** Builds the key source that Config describes. */
final class KeySourceFactory
{
    /** Null when Config names neither a JWKS document nor a JWKS URL. */
    public static function fromConfig(
        Config $config,
        ClientInterface $http,
        RequestFactoryInterface $requests,
        ?CacheInterface $cache = null,
        ?LoggerInterface $logger = null,
    ): ?PublicKeySource {
        $sources = [];
        if ($config->jwks !== null) {
            $sources[] = new StaticKeySource($config->jwks);
        }
        if (($config->jwksUrl ?? '') !== '') {
            $sources[] = new RemoteKeySource(
                url: $config->jwksUrl,
                http: $http,
                requests: $requests,
                cache: $cache,
                ttlSeconds: $config->jwksCacheTtlSeconds,
                logger: $logger ?? new NullLogger(),
            );
        }
        return match (count($sources)) {
            0 => null,
            1 => $sources[0],
            default => new ChainKeySource(...$sources),
        };
    }
}
