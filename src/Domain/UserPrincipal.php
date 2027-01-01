<?php

declare(strict_types=1);

namespace Rw3iss\AuthServer\Domain;

/**
 * A user-shaped Principal. Built from a validated access-token's claims.
 *
 * Claim mapping (auth-server/internal/auth/jwt/claims.go TokenClaims):
 *   uid           → $id
 *   email         → $email
 *   first_name    → $firstName
 *   last_name     → $lastName
 *   display_name  → $displayName
 *   org_id        → $orgId
 *   org_slug      → $orgSlug
 *   org_name      → $orgName
 *   app_id        → $appId
 *   app_code      → $appCode
 *   roles         → $roles (string[])
 *   permissions   → $permissions (string[])
 *   session_id    → $sessionId
 *   sid           → $signInId (same value through every token renewal)
 *   auth_provider → $authProvider
 *   namespace     → $namespace (home user pool; null = default pool)
 *   imp_uid       → $impersonatorUserId
 *   imp_email     → $impersonatorEmail
 *   tv            → $tokenVersion
 */
final class UserPrincipal extends Principal
{
    /**
     * @param list<string> $roles
     * @param list<string> $permissions
     */
    public function __construct(
        string $id,
        ?string $jti,
        ?int $expiresAt,
        public readonly string $email,
        public readonly ?string $firstName,
        public readonly ?string $lastName,
        public readonly ?string $displayName,
        public readonly ?string $orgId,
        public readonly ?string $orgSlug,
        public readonly ?string $orgName,
        public readonly ?string $appId,
        public readonly ?string $appCode,
        public readonly ?string $namespace,
        public readonly array $roles,
        public readonly array $permissions,
        public readonly ?string $sessionId,
        public readonly ?string $authProvider,
        public readonly ?string $impersonatorUserId,
        public readonly ?string $impersonatorEmail,
        public readonly int $tokenVersion,
        public readonly ?string $signInId = null,
    ) {
        parent::__construct('user', $id, $jti, $expiresAt);
    }

    /**
     * Build from a decoded JWT claims object (stdClass from firebase/php-jwt).
     */
    public static function fromClaims(object $c): self
    {
        $strOrNull = static fn (mixed $v): ?string => ($v === null || $v === '') ? null : (string) $v;
        /** @var list<string> $roles */
        $roles = isset($c->roles) && is_array($c->roles) ? array_values(array_map('strval', $c->roles)) : [];
        /** @var list<string> $perms */
        $perms = isset($c->permissions) && is_array($c->permissions) ? array_values(array_map('strval', $c->permissions)) : [];

        return new self(
            id: (string) ($c->uid ?? $c->sub ?? ''),
            jti: $strOrNull($c->jti ?? null),
            expiresAt: isset($c->exp) ? (int) $c->exp : null,
            email: (string) ($c->email ?? ''),
            firstName: $strOrNull($c->first_name ?? null),
            lastName: $strOrNull($c->last_name ?? null),
            displayName: $strOrNull($c->display_name ?? null),
            orgId: $strOrNull($c->org_id ?? null),
            orgSlug: $strOrNull($c->org_slug ?? null),
            orgName: $strOrNull($c->org_name ?? null),
            appId: $strOrNull($c->app_id ?? null),
            appCode: $strOrNull($c->app_code ?? null),
            namespace: $strOrNull($c->namespace ?? null),
            roles: $roles,
            permissions: $perms,
            sessionId: $strOrNull($c->session_id ?? null),
            authProvider: $strOrNull($c->auth_provider ?? null),
            impersonatorUserId: $strOrNull($c->imp_uid ?? null),
            impersonatorEmail: $strOrNull($c->imp_email ?? null),
            tokenVersion: isset($c->tv) ? (int) $c->tv : 0,
            signInId: $strOrNull($c->sid ?? null),
        );
    }

    public function hasRole(string $code): bool
    {
        return in_array($code, $this->roles, true);
    }

    public function hasAnyRole(string ...$codes): bool
    {
        return (bool) array_intersect($codes, $this->roles);
    }

    public function hasAllRoles(string ...$codes): bool
    {
        foreach ($codes as $code) {
            if (!$this->hasRole($code)) {
                return false;
            }
        }
        return true;
    }

    public function hasPermission(string $code): bool
    {
        return in_array($code, $this->permissions, true);
    }

    public function hasAnyPermission(string ...$codes): bool
    {
        return (bool) array_intersect($codes, $this->permissions);
    }

    public function isImpersonating(): bool
    {
        return $this->impersonatorUserId !== null;
    }

    public function isSystemAdmin(): bool
    {
        return $this->hasRole('system_admin');
    }

    public function isOrgAdmin(): bool
    {
        return $this->orgId !== null && $this->hasRole('org_admin');
    }
}
