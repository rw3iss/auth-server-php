<?php

declare(strict_types=1);

namespace Rw3iss\AuthServer\Keys;

use Firebase\JWT\Key;
use Psr\Http\Client\ClientInterface;
use Psr\Http\Message\RequestFactoryInterface;
use Psr\Log\LoggerInterface;
use Psr\Log\NullLogger;
use Psr\SimpleCache\CacheInterface;
use Rw3iss\AuthServer\Contracts\Clock;
use Rw3iss\AuthServer\Contracts\PublicKeySource;
use Rw3iss\AuthServer\Defaults;
use Rw3iss\AuthServer\Tokens\SystemClock;

/**
 * Keys from the auth-server's `/.well-known/jwks.json`.
 *
 * PHP starts from nothing on each request, so the document is kept in a PSR-16
 * cache. Without a cache, each request that validates a token fetches it.
 *
 *   - Refetch when the copy is older than the TTL, or the `kid` is unknown
 *     (a key rotation).
 *   - At most one fetch per cooldown: a stream of tokens with made-up key ids
 *     must not become a stream of requests to the auth-server.
 *   - A failed refetch keeps the old keys. With no keys at all, find() returns
 *     null and the token is refused.
 *
 * The HTTP timeout belongs to the PSR-18 client: give it a short one.
 */
final class RemoteKeySource implements PublicKeySource
{
    /** How long a copy is kept as a fallback while the auth-server is down. */
    private const RETAIN_SECONDS = 7 * 24 * 3600;

    /** @var array{keys: list<array<string,mixed>>, fetched: int, attempted: int}|null */
    private ?array $state = null;

    private readonly string $cacheKey;

    public function __construct(
        private readonly string $url,
        private readonly ClientInterface $http,
        private readonly RequestFactoryInterface $requests,
        private readonly ?CacheInterface $cache = null,
        private readonly int $ttlSeconds = Defaults::JWKS_CACHE_TTL_SECONDS,
        private readonly int $cooldownSeconds = Defaults::JWKS_COOLDOWN_SECONDS,
        private readonly Clock $clock = new SystemClock(),
        private readonly LoggerInterface $logger = new NullLogger(),
    ) {
        // PSR-16 reserves `:` and friends; keep to characters every cache takes.
        $this->cacheKey = 'rw3iss_auth.jwks.' . substr(hash('sha256', $url), 0, 32);
    }

    public function find(string $kid): ?Key
    {
        // Another process may have fetched newer keys since this one last looked.
        $key = $this->state === null ? null : JwkSet::find($this->state['keys'], $kid);
        if ($key === null || $this->isStale()) {
            $this->state = $this->load() ?? $this->state;
            $key = $this->state === null ? null : JwkSet::find($this->state['keys'], $kid);
        }

        if (($key === null || $this->isStale()) && $this->mayFetch()) {
            $this->refresh();
            $key = JwkSet::find($this->state['keys'] ?? [], $kid);
        }
        return $key;
    }

    private function isStale(): bool
    {
        return $this->state === null || $this->clock->now() - $this->state['fetched'] >= $this->ttlSeconds;
    }

    private function mayFetch(): bool
    {
        return $this->state === null || $this->clock->now() - $this->state['attempted'] >= $this->cooldownSeconds;
    }

    private function refresh(): void
    {
        $now = $this->clock->now();
        $previous = $this->state ?? ['keys' => [], 'fetched' => 0, 'attempted' => 0];

        if ($previous['keys'] !== []) {
            // Claim the attempt first, so parallel requests use the old keys
            // instead of all fetching at once.
            $this->store(['attempted' => $now] + $previous);
        }
        try {
            $this->store(['keys' => $this->fetch(), 'fetched' => $now, 'attempted' => $now]);
        } catch (\Throwable $e) {
            $this->logger->warning('auth: JWKS refresh failed', ['url' => $this->url, 'error' => $e->getMessage()]);
            $this->store(['attempted' => $now] + $previous);
        }
    }

    /** @return list<array<string,mixed>> */
    private function fetch(): array
    {
        $request = $this->requests->createRequest('GET', $this->url)->withHeader('Accept', 'application/json');
        $response = $this->http->sendRequest($request);
        if ($response->getStatusCode() !== 200) {
            throw new \RuntimeException('HTTP ' . $response->getStatusCode());
        }
        $document = json_decode((string) $response->getBody(), true, 16, JSON_THROW_ON_ERROR);
        return JwkSet::accessKeys(is_array($document) ? $document : []);
    }

    /** @return array{keys: list<array<string,mixed>>, fetched: int, attempted: int}|null */
    private function load(): ?array
    {
        try {
            $state = $this->cache?->get($this->cacheKey);
        } catch (\Throwable) {
            return null;
        }
        return is_array($state) && is_array($state['keys'] ?? null)
            && is_int($state['fetched'] ?? null) && is_int($state['attempted'] ?? null) ? $state : null;
    }

    /** @param array{keys: list<array<string,mixed>>, fetched: int, attempted: int} $state */
    private function store(array $state): void
    {
        $this->state = $state;
        try {
            $this->cache?->set($this->cacheKey, $state, self::RETAIN_SECONDS);
        } catch (\Throwable) {
            // The copy in this object still serves the current request.
        }
    }
}
