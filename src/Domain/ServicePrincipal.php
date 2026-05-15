<?php

declare(strict_types=1);

namespace Vendidit\AuthServer\Domain;

/**
 * A service-shaped Principal. Issued via the OAuth2 client_credentials
 * grant (POST /oauth/token) — token_type=="service".
 *
 * See auth-server/internal/auth/jwt/claims.go TokenClaims service fields.
 */
final class ServicePrincipal extends Principal
{
    /** @param list<string> $scopes */
    public function __construct(
        string $id,                       // ClientID
        ?string $jti,
        ?int $expiresAt,
        public readonly ?string $serviceName,
        public readonly array $scopes,
    ) {
        parent::__construct('service', $id, $jti, $expiresAt);
    }

    public static function fromClaims(object $c): self
    {
        /** @var list<string> $scopes */
        $scopes = isset($c->scopes) && is_array($c->scopes) ? array_values(array_map('strval', $c->scopes)) : [];

        return new self(
            id: (string) ($c->client_id ?? $c->sub ?? ''),
            jti: isset($c->jti) ? (string) $c->jti : null,
            expiresAt: isset($c->exp) ? (int) $c->exp : null,
            serviceName: isset($c->service_name) ? (string) $c->service_name : null,
            scopes: $scopes,
        );
    }

    public function hasScope(string $code): bool
    {
        return in_array($code, $this->scopes, true);
    }
}
