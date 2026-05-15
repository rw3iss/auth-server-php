<?php

declare(strict_types=1);

namespace Vendidit\AuthServer\Tokens;

use Firebase\JWT\BeforeValidException;
use Firebase\JWT\ExpiredException;
use Firebase\JWT\JWT;
use Firebase\JWT\Key;
use Firebase\JWT\SignatureInvalidException;
use Vendidit\AuthServer\Contracts\RevocationCache;
use Vendidit\AuthServer\Contracts\TokenValidator;
use Vendidit\AuthServer\Defaults;
use Vendidit\AuthServer\Domain\Principal;
use Vendidit\AuthServer\Domain\ServicePrincipal;
use Vendidit\AuthServer\Domain\UserPrincipal;
use Vendidit\AuthServer\Exceptions\TokenExpiredException;
use Vendidit\AuthServer\Exceptions\TokenInvalidException;
use Vendidit\AuthServer\Exceptions\TokenRevokedException;

/**
 * Local HS256 access-token validator.
 *
 * Validation order (mirroring auth-server/internal/auth/jwt/service.go
 * ValidateAccessToken):
 *
 *   1. Decode JWT with active secret.
 *      - On SignatureInvalid + previous-slot configured, retry once with
 *        previous secret. Any other failure is final (parity with
 *        parseWithRotation, jwt/service.go ~190).
 *      - Audience + issuer enforced via firebase/php-jwt.
 *
 *   2. Reject refresh tokens — they MUST NOT authenticate requests
 *      (auth-server-client TokenValidatorService:58-60).
 *
 *   3. Optional revocation gate (when a RevocationCache is wired):
 *      - jti blacklist → TokenRevokedException
 *      - per-user token-version (tv) < current → TokenRevokedException
 *      Both fail-open on backend errors (matches Go server NoOpTokenCache).
 *
 *   4. Build typed Principal:
 *      - token_type === 'service' → ServicePrincipal
 *      - else → UserPrincipal
 *
 * Note: firebase/php-jwt's audience/issuer enforcement requires the claims
 * to be present on the token. The Go server always emits both via the
 * jwt.RegisteredClaims embed in TokenClaims (claims.go line 11).
 */
final class JwtValidator implements TokenValidator
{
    public function __construct(
        private readonly string $accessSecret,
        private readonly ?string $accessSecretPrevious = null,
        private readonly string $issuer = Defaults::JWT_ISSUER,
        private readonly string $audience = Defaults::JWT_AUDIENCE,
        private readonly int $leewaySeconds = Defaults::JWT_LEEWAY_SECONDS,
        private readonly ?RevocationCache $cache = null,
        private readonly bool $checkRevocation = true,
        private readonly bool $checkTokenVersion = true,
    ) {
        if ($accessSecret === '') {
            throw new \InvalidArgumentException('JwtValidator: access secret must not be empty');
        }
    }

    public function validate(string $jwt): Principal
    {
        if ($jwt === '') {
            throw new TokenInvalidException('empty token');
        }

        // firebase/php-jwt static leeway. Set per-validate so concurrent
        // validators in the same process don't fight each other if they
        // ever differ — practically a single value across the process.
        JWT::$leeway = $this->leewaySeconds;

        $decoded = $this->decode($jwt);
        $this->assertAudience($decoded);
        $this->assertIssuer($decoded);
        $this->assertNotRefreshToken($decoded);

        if ($this->cache !== null) {
            $this->assertNotRevoked($decoded);
        }

        $tokenType = $decoded->token_type ?? Defaults::TOKEN_TYPE_ACCESS;
        if ($tokenType === Defaults::TOKEN_TYPE_SERVICE) {
            return ServicePrincipal::fromClaims($decoded);
        }
        return UserPrincipal::fromClaims($decoded);
    }

    /**
     * Decode the token with previous-slot rotation. Mirrors
     * parseWithRotation in auth-server's jwt/service.go: signature-mismatch
     * is the ONLY error that justifies a previous-secret retry.
     */
    private function decode(string $jwt): object
    {
        try {
            return JWT::decode($jwt, new Key($this->accessSecret, Defaults::JWT_ALGORITHM));
        } catch (SignatureInvalidException $e) {
            if ($this->accessSecretPrevious === null || $this->accessSecretPrevious === '') {
                throw new TokenInvalidException('signature invalid', $e);
            }
            try {
                return JWT::decode($jwt, new Key($this->accessSecretPrevious, Defaults::JWT_ALGORITHM));
            } catch (ExpiredException $e2) {
                throw new TokenExpiredException('token expired', $e2);
            } catch (\Throwable $e2) {
                throw new TokenInvalidException('signature invalid (previous slot)', $e2);
            }
        } catch (ExpiredException $e) {
            throw new TokenExpiredException('token expired', $e);
        } catch (BeforeValidException $e) {
            throw new TokenInvalidException('token not yet valid', $e);
        } catch (\UnexpectedValueException $e) {
            // Covers malformed JWT, unknown algorithm, etc.
            throw new TokenInvalidException('malformed token: ' . $e->getMessage(), $e);
        } catch (\Throwable $e) {
            throw new TokenInvalidException('decode failed: ' . $e->getMessage(), $e);
        }
    }

    private function assertAudience(object $claims): void
    {
        $aud = $claims->aud ?? null;
        $found = false;
        if (is_string($aud)) {
            $found = $aud === $this->audience;
        } elseif (is_array($aud)) {
            $found = in_array($this->audience, $aud, true);
        }
        if (!$found) {
            throw new TokenInvalidException("audience mismatch (expected {$this->audience})");
        }
    }

    private function assertIssuer(object $claims): void
    {
        $iss = isset($claims->iss) ? (string) $claims->iss : '';
        if ($iss !== $this->issuer) {
            throw new TokenInvalidException("issuer mismatch (expected {$this->issuer}, got {$iss})");
        }
    }

    private function assertNotRefreshToken(object $claims): void
    {
        $tt = $claims->token_type ?? Defaults::TOKEN_TYPE_ACCESS;
        if ($tt === Defaults::TOKEN_TYPE_REFRESH) {
            throw new TokenInvalidException('refresh tokens cannot authenticate requests');
        }
    }

    private function assertNotRevoked(object $claims): void
    {
        if ($this->cache === null) {
            return;
        }
        // jti blacklist (per-token revocation)
        if ($this->checkRevocation) {
            $jti = isset($claims->jti) ? (string) $claims->jti : '';
            if ($jti !== '') {
                try {
                    if ($this->cache->exists(Defaults::CACHE_KEY_BLACKLIST . $jti)) {
                        throw new TokenRevokedException('jti blacklisted');
                    }
                } catch (TokenRevokedException $e) {
                    throw $e;
                } catch (\Throwable) {
                    // Fail-open on backend errors.
                }
            }
        }
        // Token version (per-user immediate revoke via LogoutAll / role change)
        if ($this->checkTokenVersion) {
            $uid = (string) ($claims->uid ?? $claims->sub ?? '');
            $tv = isset($claims->tv) ? (int) $claims->tv : 0;
            if ($uid !== '') {
                try {
                    $current = $this->cache->get(Defaults::CACHE_KEY_USER_TV . $uid);
                    if ($current !== null && (int) $current > $tv) {
                        throw new TokenRevokedException('token_version superseded');
                    }
                } catch (TokenRevokedException $e) {
                    throw $e;
                } catch (\Throwable) {
                    // Fail-open on backend errors.
                }
            }
        }
    }
}
