<?php

declare(strict_types=1);

namespace Vendidit\AuthServer\Domain;

/**
 * Response from /auth/login, /auth/register, /auth/refresh,
 * /auth/sso/exchange.
 *
 * Wire shape (auth-server/internal/api/dto/auth.go LoginResponse):
 *   { user?, organization?, tokens?, roles?, permissions?, requires_2fa? }
 *
 * The tokens field is null when requiresTwoFactor is true.
 */
final class AuthResponse
{
    /**
     * @param array<string,mixed>|null $user
     * @param array<string,mixed>|null $organization
     * @param list<string> $roles
     * @param list<string> $permissions
     */
    public function __construct(
        public readonly ?array $user,
        public readonly ?array $organization,
        public readonly ?TokenPair $tokens,
        public readonly array $roles,
        public readonly array $permissions,
        public readonly bool $requiresTwoFactor,
    ) {
    }

    /** @param array<string,mixed> $row */
    public static function fromArray(array $row): self
    {
        $tokens = null;
        if (isset($row['tokens']) && is_array($row['tokens'])) {
            $tokens = TokenPair::fromArray($row['tokens']);
        }
        /** @var list<string> $roles */
        $roles = isset($row['roles']) && is_array($row['roles']) ? array_values(array_map('strval', $row['roles'])) : [];
        /** @var list<string> $perms */
        $perms = isset($row['permissions']) && is_array($row['permissions']) ? array_values(array_map('strval', $row['permissions'])) : [];

        return new self(
            user: isset($row['user']) && is_array($row['user']) ? $row['user'] : null,
            organization: isset($row['organization']) && is_array($row['organization']) ? $row['organization'] : null,
            tokens: $tokens,
            roles: $roles,
            permissions: $perms,
            requiresTwoFactor: (bool) ($row['requires_2fa'] ?? false),
        );
    }
}
