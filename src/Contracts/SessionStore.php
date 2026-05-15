<?php

declare(strict_types=1);

namespace Vendidit\AuthServer\Contracts;

use Vendidit\AuthServer\Domain\TokenPair;

/**
 * Storage for the current user's tokens + per-session CSRF / SSO state.
 *
 * Implementations:
 *   - InMemorySessionStore (tests, single-process)
 *   - CookieSessionStore (encrypted HttpOnly cookies; Laravel wraps this)
 *   - PhpSessionStore ($_SESSION-backed)
 */
interface SessionStore
{
    public function readAccessToken(): ?string;

    public function readRefreshToken(): ?string;

    public function writeTokens(TokenPair $tokens): void;

    public function clear(): void;

    public function readCsrfToken(): ?string;

    public function rotateCsrfToken(): string;

    /** @return array<string,mixed>|null */
    public function readSsoState(string $state): ?array;

    /** @param array<string,mixed> $payload */
    public function writeSsoState(string $state, array $payload, int $ttlSeconds = 600): void;

    public function consumeSsoState(string $state): ?array;
}
