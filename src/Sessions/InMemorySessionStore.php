<?php

declare(strict_types=1);

namespace Vendidit\AuthServer\Sessions;

use Vendidit\AuthServer\Contracts\SessionStore;
use Vendidit\AuthServer\Domain\TokenPair;

/** Single-process session store for tests + CLI. */
final class InMemorySessionStore implements SessionStore
{
    private ?TokenPair $tokens = null;
    private ?string $csrf = null;

    /** @var array<string,array{payload:array<string,mixed>,expires_at:int}> */
    private array $ssoState = [];

    public function readAccessToken(): ?string
    {
        return $this->tokens?->accessToken;
    }

    public function readRefreshToken(): ?string
    {
        return $this->tokens?->refreshToken;
    }

    public function writeTokens(TokenPair $tokens): void
    {
        $this->tokens = $tokens;
    }

    public function clear(): void
    {
        $this->tokens = null;
    }

    public function readCsrfToken(): ?string
    {
        return $this->csrf;
    }

    public function rotateCsrfToken(): string
    {
        $this->csrf = bin2hex(random_bytes(16));
        return $this->csrf;
    }

    public function readSsoState(string $state): ?array
    {
        $row = $this->ssoState[$state] ?? null;
        if ($row === null) {
            return null;
        }
        if ($row['expires_at'] < time()) {
            unset($this->ssoState[$state]);
            return null;
        }
        return $row['payload'];
    }

    public function writeSsoState(string $state, array $payload, int $ttlSeconds = 600): void
    {
        $this->ssoState[$state] = [
            'payload' => $payload,
            'expires_at' => time() + $ttlSeconds,
        ];
    }

    public function consumeSsoState(string $state): ?array
    {
        $row = $this->readSsoState($state);
        unset($this->ssoState[$state]);
        return $row;
    }
}
