<?php

declare(strict_types=1);

namespace Rw3iss\AuthServer\Tokens;

use Firebase\JWT\BeforeValidException;
use Firebase\JWT\ExpiredException;
use Firebase\JWT\JWT;
use Firebase\JWT\Key;
use Firebase\JWT\SignatureInvalidException;
use Psr\Log\LoggerInterface;
use Psr\Log\NullLogger;
use Rw3iss\AuthServer\Contracts\PublicKeySource;
use Rw3iss\AuthServer\Contracts\RevocationCache;
use Rw3iss\AuthServer\Contracts\TokenValidator;
use Rw3iss\AuthServer\Defaults;
use Rw3iss\AuthServer\Domain\Principal;
use Rw3iss\AuthServer\Domain\ServicePrincipal;
use Rw3iss\AuthServer\Domain\UserPrincipal;
use Rw3iss\AuthServer\Exceptions\TokenExpiredException;
use Rw3iss\AuthServer\Exceptions\TokenInvalidException;
use Rw3iss\AuthServer\Exceptions\TokenRevokedException;

/**
 * Local access-token validator. Mirrors auth-server's ValidateAccessToken:
 *
 *   1. Signature, by the algorithm in the header:
 *      - ES256 → the public key with the token's `kid` (PublicKeySource).
 *      - HS256 → the shared secret, then the previous one on a signature
 *        mismatch only. Accepted only when a secret is configured.
 *      No usable key means the token is refused.
 *   2. Expiry, audience and issuer.
 *   3. Refresh tokens are refused; they never authenticate a request.
 *   4. Revocation, in one cache call (when a RevocationCache is wired): the
 *      token (jti), its sign-in (sid) and the user's token-version (tv).
 *      Accepts the token when the cache is unreachable.
 *   5. ServicePrincipal or UserPrincipal, by `token_type`.
 *
 * Configure both key kinds only while the auth-server changes over to ES256.
 * As long as the secret stays configured, whoever holds it can mint tokens.
 */
final class JwtValidator implements TokenValidator
{
    public function __construct(
        private readonly string $accessSecret = '',
        private readonly ?string $accessSecretPrevious = null,
        private readonly string $issuer = Defaults::JWT_ISSUER,
        private readonly string $audience = Defaults::JWT_AUDIENCE,
        private readonly int $leewaySeconds = Defaults::JWT_LEEWAY_SECONDS,
        private readonly ?RevocationCache $cache = null,
        private readonly bool $checkRevocation = true,
        private readonly bool $checkTokenVersion = true,
        private readonly ?PublicKeySource $keys = null,
        private readonly LoggerInterface $logger = new NullLogger(),
    ) {
        if ($accessSecret === '' && $keys === null) {
            throw new \InvalidArgumentException('JwtValidator: needs public keys, an access secret, or both');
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
     * Verify the signature with the key the token's algorithm belongs to.
     *
     * The algorithm in the header is the sender's claim, so it only selects
     * between our own key sets: ES256 reaches public keys alone and HS256 the
     * shared secret alone. A public key can therefore never be used as an HMAC
     * secret.
     */
    private function decode(string $jwt): object
    {
        $header = $this->header($jwt);
        $alg = $header['alg'] ?? null;

        if ($alg === Defaults::JWT_ALGORITHM_PUBLIC && $this->keys !== null) {
            $kid = $header['kid'] ?? null;
            $key = is_string($kid) && $kid !== '' ? $this->keys->find($kid) : null;
            if ($key === null) {
                throw new TokenInvalidException('unknown signing key');
            }
            return $this->verify($jwt, $key);
        }
        if ($alg === Defaults::JWT_ALGORITHM && $this->accessSecret !== '') {
            return $this->decodeWithSecret($jwt);
        }
        throw new TokenInvalidException('signing algorithm not accepted');
    }

    /** @return array<mixed> */
    private function header(string $jwt): array
    {
        $header = json_decode((string) base64_decode(strtr(explode('.', $jwt, 2)[0], '-_', '+/'), true), true);
        if (!is_array($header)) {
            throw new TokenInvalidException('malformed token');
        }
        return $header;
    }

    /**
     * Previous-slot rotation. Mirrors parseWithRotation in auth-server's
     * jwt/service.go: signature-mismatch is the ONLY error that justifies a
     * previous-secret retry.
     */
    private function decodeWithSecret(string $jwt): object
    {
        try {
            return $this->verify($jwt, new Key($this->accessSecret, Defaults::JWT_ALGORITHM));
        } catch (TokenInvalidException $e) {
            if (!$e->getPrevious() instanceof SignatureInvalidException || ($this->accessSecretPrevious ?? '') === '') {
                throw $e;
            }
            return $this->verify($jwt, new Key($this->accessSecretPrevious, Defaults::JWT_ALGORITHM));
        }
    }

    private function verify(string $jwt, Key $key): object
    {
        try {
            return JWT::decode($jwt, $key);
        } catch (SignatureInvalidException $e) {
            throw new TokenInvalidException('signature invalid', $e);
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

    /**
     * Every revocation key of this token, read in one call.
     *
     * Fails open: a cache outage must not sign everybody out.
     */
    private function assertNotRevoked(object $claims): void
    {
        $text = static fn (string $claim): string => isset($claims->{$claim}) && is_scalar($claims->{$claim})
            ? (string) $claims->{$claim} : '';
        $jti = $text('jti');
        $sid = $text('sid');
        $uid = $text('uid') !== '' ? $text('uid') : $text('sub');
        $isService = $text('token_type') === Defaults::TOKEN_TYPE_SERVICE;

        $blacklistKey = $this->checkRevocation && $jti !== '' ? Defaults::CACHE_KEY_BLACKLIST . $jti : null;
        // Tokens issued before the claim existed carry no sid.
        $signInKey = $this->checkRevocation && $sid !== '' ? Defaults::CACHE_KEY_REVOKED_SID . $sid : null;
        $versionKey = $this->checkTokenVersion && !$isService && $uid !== '' ? Defaults::CACHE_KEY_USER_TV . $uid : null;

        $keys = array_values(array_filter([$blacklistKey, $signInKey, $versionKey], static fn (?string $k): bool => $k !== null));
        if ($this->cache === null || $keys === []) {
            return;
        }
        try {
            $found = $this->cache->getMultiple($keys);
        } catch (\Throwable $e) {
            $this->logger->warning('auth: revocation lookup failed (token accepted)', ['error' => $e->getMessage()]);
            return;
        }

        if ($blacklistKey !== null && ($found[$blacklistKey] ?? null) !== null) {
            throw new TokenRevokedException('jti blacklisted');
        }
        if ($signInKey !== null && ($found[$signInKey] ?? null) !== null) {
            throw new TokenRevokedException('sign-in ended');
        }
        if ($versionKey !== null && (int) ($found[$versionKey] ?? 0) > (int) ($claims->tv ?? 0)) {
            throw new TokenRevokedException('token_version superseded');
        }
    }
}
