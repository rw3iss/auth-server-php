<?php

declare(strict_types=1);

namespace Vendidit\AuthServer\Domain;

/**
 * Discriminated union: a validated token resolves to a UserPrincipal or
 * a ServicePrincipal. Wire-compatible with the NestJS auth-server-client's
 * AuthenticatedUser interface (auth-server-client/src/interfaces/*).
 */
abstract class Principal
{
    public function __construct(
        public readonly string $kind,        // 'user' | 'service'
        public readonly string $id,          // user id OR client id
        public readonly ?string $jti,
        public readonly ?int $expiresAt,
    ) {
    }

    public function isUser(): bool
    {
        return $this->kind === 'user';
    }

    public function isService(): bool
    {
        return $this->kind === 'service';
    }
}
