<?php

declare(strict_types=1);

namespace Vendidit\AuthServer\Domain;

/**
 * The token pair returned by /auth/login, /auth/refresh, /auth/sso/exchange.
 *
 * Wire shape (auth-server/internal/api/dto/auth.go TokenResponse):
 *   { access_token, refresh_token, token_type, expires_in, expires_at }
 */
final class TokenPair
{
    public function __construct(
        public readonly string $accessToken,
        public readonly string $refreshToken,
        public readonly string $tokenType,
        public readonly int $expiresIn,
        public readonly string $expiresAt,
    ) {
    }

    /** @param array<string,mixed> $row */
    public static function fromArray(array $row): self
    {
        return new self(
            accessToken: (string) ($row['access_token'] ?? ''),
            refreshToken: (string) ($row['refresh_token'] ?? ''),
            tokenType: (string) ($row['token_type'] ?? 'Bearer'),
            expiresIn: (int) ($row['expires_in'] ?? 0),
            expiresAt: (string) ($row['expires_at'] ?? ''),
        );
    }

    /** Absolute expiry as unix epoch seconds. Falls back to (now + expires_in). */
    public function expiresAtSeconds(): int
    {
        $parsed = strtotime($this->expiresAt);
        if ($parsed !== false) {
            return $parsed;
        }
        return time() + $this->expiresIn;
    }

    /** @return array<string,mixed> */
    public function toArray(): array
    {
        return [
            'access_token' => $this->accessToken,
            'refresh_token' => $this->refreshToken,
            'token_type' => $this->tokenType,
            'expires_in' => $this->expiresIn,
            'expires_at' => $this->expiresAt,
        ];
    }
}
