<?php

declare(strict_types=1);

namespace Vendidit\AuthServer\Tests\Unit;

use Firebase\JWT\JWT;
use PHPUnit\Framework\TestCase;
use Vendidit\AuthServer\Cache\InMemoryRevocationCache;
use Vendidit\AuthServer\Cache\NullRevocationCache;
use Vendidit\AuthServer\Defaults;
use Vendidit\AuthServer\Domain\ServicePrincipal;
use Vendidit\AuthServer\Domain\UserPrincipal;
use Vendidit\AuthServer\Exceptions\TokenExpiredException;
use Vendidit\AuthServer\Exceptions\TokenInvalidException;
use Vendidit\AuthServer\Exceptions\TokenRevokedException;
use Vendidit\AuthServer\Tokens\JwtValidator;

final class JwtValidatorTest extends TestCase
{
    private const ACTIVE_SECRET = 'active-secret-must-be-long-enough-32+';
    private const PREVIOUS_SECRET = 'previous-secret-must-be-long-enough-32+';
    private const ISSUER = 'ven-auth';
    private const AUDIENCE = 'ven-platform';

    public function test_validates_valid_user_token_and_builds_user_principal(): void
    {
        $jwt = $this->makeAccessToken();
        $validator = $this->validator();

        $principal = $validator->validate($jwt);

        $this->assertInstanceOf(UserPrincipal::class, $principal);
        $this->assertSame('user-123', $principal->id);
        $this->assertSame('alice@example.com', $principal->email);
        $this->assertTrue($principal->hasRole('seller'));
        $this->assertTrue($principal->hasPermission('orders:create'));
        $this->assertSame('marketplace-buyer', $principal->appCode);
        $this->assertSame('org-1', $principal->orgId);
        $this->assertSame(2, $principal->tokenVersion);
    }

    public function test_service_token_resolves_to_service_principal(): void
    {
        $jwt = $this->makeServiceToken();
        $validator = $this->validator();

        $principal = $validator->validate($jwt);

        $this->assertInstanceOf(ServicePrincipal::class, $principal);
        $this->assertSame('rm-prod-abc123', $principal->id);
        $this->assertSame('release-manager', $principal->serviceName);
        $this->assertContains('catalog:write', $principal->scopes);
        $this->assertTrue($principal->hasScope('catalog:write'));
        $this->assertFalse($principal->hasScope('unknown'));
    }

    public function test_rejects_refresh_token_for_authentication(): void
    {
        $jwt = $this->makeToken(['token_type' => Defaults::TOKEN_TYPE_REFRESH]);
        $validator = $this->validator();

        $this->expectException(TokenInvalidException::class);
        $this->expectExceptionMessage('refresh tokens cannot authenticate');
        $validator->validate($jwt);
    }

    public function test_throws_expired_when_exp_passed(): void
    {
        $jwt = $this->makeAccessToken(exp: time() - 3600);
        $validator = $this->validator();

        $this->expectException(TokenExpiredException::class);
        $validator->validate($jwt);
    }

    public function test_throws_invalid_on_wrong_audience(): void
    {
        $jwt = $this->makeAccessToken(audience: 'someone-elses-platform');
        $validator = $this->validator();

        $this->expectException(TokenInvalidException::class);
        $validator->validate($jwt);
    }

    public function test_throws_invalid_on_wrong_issuer(): void
    {
        $jwt = $this->makeAccessToken(issuer: 'attacker-issuer');
        $validator = $this->validator();

        $this->expectException(TokenInvalidException::class);
        $validator->validate($jwt);
    }

    public function test_throws_invalid_on_signature_mismatch(): void
    {
        $jwt = $this->makeAccessToken(secret: 'completely-different-secret-32++++++');
        $validator = $this->validator();

        $this->expectException(TokenInvalidException::class);
        $validator->validate($jwt);
    }

    public function test_signature_mismatch_falls_back_to_previous_secret(): void
    {
        // Token signed with the OLD secret. Validator's active is NEW,
        // previous is OLD — fallback should succeed.
        $jwt = $this->makeAccessToken(secret: self::PREVIOUS_SECRET);
        $validator = new JwtValidator(
            accessSecret: self::ACTIVE_SECRET,
            accessSecretPrevious: self::PREVIOUS_SECRET,
            issuer: self::ISSUER,
            audience: self::AUDIENCE,
            cache: new NullRevocationCache(),
        );

        $principal = $validator->validate($jwt);
        $this->assertSame('user-123', $principal->id);
    }

    public function test_non_signature_errors_do_not_attempt_previous_slot(): void
    {
        // Expired token signed with the ACTIVE secret. Should NOT silently
        // succeed against previous; should throw TokenExpiredException.
        $jwt = $this->makeAccessToken(exp: time() - 60);
        $validator = new JwtValidator(
            accessSecret: self::ACTIVE_SECRET,
            accessSecretPrevious: self::PREVIOUS_SECRET,
            issuer: self::ISSUER,
            audience: self::AUDIENCE,
            cache: new NullRevocationCache(),
        );

        $this->expectException(TokenExpiredException::class);
        $validator->validate($jwt);
    }

    public function test_blacklist_check_rejects_revoked_jti(): void
    {
        $cache = new InMemoryRevocationCache();
        $cache->set(Defaults::CACHE_KEY_BLACKLIST . 'jti-1', '1');
        $validator = new JwtValidator(
            accessSecret: self::ACTIVE_SECRET,
            issuer: self::ISSUER,
            audience: self::AUDIENCE,
            cache: $cache,
        );
        $jwt = $this->makeAccessToken(jti: 'jti-1');

        $this->expectException(TokenRevokedException::class);
        $this->expectExceptionMessage('blacklist');
        $validator->validate($jwt);
    }

    public function test_token_version_check_rejects_when_user_tv_exceeds_claim(): void
    {
        $cache = new InMemoryRevocationCache();
        $cache->set(Defaults::CACHE_KEY_USER_TV . 'user-123', '5'); // bumped past claim's tv=2
        $validator = new JwtValidator(
            accessSecret: self::ACTIVE_SECRET,
            issuer: self::ISSUER,
            audience: self::AUDIENCE,
            cache: $cache,
        );
        $jwt = $this->makeAccessToken(); // tv=2

        $this->expectException(TokenRevokedException::class);
        $this->expectExceptionMessage('token_version superseded');
        $validator->validate($jwt);
    }

    public function test_token_version_equal_or_above_passes(): void
    {
        $cache = new InMemoryRevocationCache();
        $cache->set(Defaults::CACHE_KEY_USER_TV . 'user-123', '2'); // equal, not >
        $validator = new JwtValidator(
            accessSecret: self::ACTIVE_SECRET,
            issuer: self::ISSUER,
            audience: self::AUDIENCE,
            cache: $cache,
        );
        $jwt = $this->makeAccessToken();

        $principal = $validator->validate($jwt);
        $this->assertSame('user-123', $principal->id);
    }

    public function test_empty_token_is_rejected(): void
    {
        $this->expectException(TokenInvalidException::class);
        $this->validator()->validate('');
    }

    public function test_malformed_token_is_rejected(): void
    {
        $this->expectException(TokenInvalidException::class);
        $this->validator()->validate('this.is.not.a.jwt');
    }

    public function test_leeway_allows_recently_expired_tokens(): void
    {
        // Token expired 5 seconds ago; leeway 30s → should still pass.
        $jwt = $this->makeAccessToken(exp: time() - 5);
        $validator = new JwtValidator(
            accessSecret: self::ACTIVE_SECRET,
            issuer: self::ISSUER,
            audience: self::AUDIENCE,
            leewaySeconds: 30,
            cache: new NullRevocationCache(),
        );
        $principal = $validator->validate($jwt);
        $this->assertSame('user-123', $principal->id);
    }

    public function test_check_revocation_disabled_skips_blacklist_lookup(): void
    {
        $cache = new InMemoryRevocationCache();
        $cache->set(Defaults::CACHE_KEY_BLACKLIST . 'jti-1', '1');
        $validator = new JwtValidator(
            accessSecret: self::ACTIVE_SECRET,
            issuer: self::ISSUER,
            audience: self::AUDIENCE,
            cache: $cache,
            checkRevocation: false,
            checkTokenVersion: true,
        );
        $jwt = $this->makeAccessToken(jti: 'jti-1');

        $principal = $validator->validate($jwt);
        $this->assertSame('user-123', $principal->id);
    }

    public function test_impersonation_claims_are_surfaced(): void
    {
        $jwt = $this->makeAccessToken(extra: [
            'imp_uid' => 'admin-1',
            'imp_email' => 'admin@example.com',
        ]);
        $principal = $this->validator()->validate($jwt);
        $this->assertInstanceOf(UserPrincipal::class, $principal);
        $this->assertTrue($principal->isImpersonating());
        $this->assertSame('admin-1', $principal->impersonatorUserId);
        $this->assertSame('admin@example.com', $principal->impersonatorEmail);
    }

    public function test_system_admin_helper_works(): void
    {
        $jwt = $this->makeAccessToken(extra: ['roles' => ['system_admin']]);
        $principal = $this->validator()->validate($jwt);
        $this->assertInstanceOf(UserPrincipal::class, $principal);
        $this->assertTrue($principal->isSystemAdmin());
    }

    /* -------- helpers -------- */

    private function validator(): JwtValidator
    {
        return new JwtValidator(
            accessSecret: self::ACTIVE_SECRET,
            issuer: self::ISSUER,
            audience: self::AUDIENCE,
            cache: new NullRevocationCache(),
        );
    }

    /** @param array<string,mixed> $extra */
    private function makeAccessToken(
        ?int $exp = null,
        string $audience = self::AUDIENCE,
        string $issuer = self::ISSUER,
        string $secret = self::ACTIVE_SECRET,
        string $jti = 'jti-default',
        array $extra = [],
    ): string {
        $now = time();
        $payload = array_merge([
            'iss' => $issuer,
            'aud' => $audience,
            'iat' => $now - 1,
            'nbf' => $now - 1,
            'exp' => $exp ?? ($now + 900),
            'jti' => $jti,
            'sub' => 'user-123',
            'uid' => 'user-123',
            'email' => 'alice@example.com',
            'first_name' => 'Alice',
            'last_name' => 'Doe',
            'roles' => ['seller'],
            'permissions' => ['orders:create'],
            'token_type' => 'access',
            'app_id' => 'app-1',
            'app_code' => 'marketplace-buyer',
            'org_id' => 'org-1',
            'org_slug' => 'acme',
            'tv' => 2,
        ], $extra);
        return JWT::encode($payload, $secret, 'HS256');
    }

    /** @param array<string,mixed> $payload */
    private function makeToken(array $payload, string $secret = self::ACTIVE_SECRET): string
    {
        $now = time();
        $payload = array_merge([
            'iss' => self::ISSUER,
            'aud' => self::AUDIENCE,
            'iat' => $now - 1,
            'nbf' => $now - 1,
            'exp' => $now + 900,
            'jti' => 'jti-default',
            'sub' => 'user-123',
            'uid' => 'user-123',
            'email' => 'alice@example.com',
            'roles' => [],
            'permissions' => [],
            'token_type' => 'access',
            'tv' => 1,
        ], $payload);
        return JWT::encode($payload, $secret, 'HS256');
    }

    private function makeServiceToken(): string
    {
        $now = time();
        $payload = [
            'iss' => self::ISSUER,
            'aud' => self::AUDIENCE,
            'iat' => $now - 1,
            'nbf' => $now - 1,
            'exp' => $now + 900,
            'jti' => 'jti-svc',
            'sub' => 'rm-prod-abc123',
            'token_type' => 'service',
            'client_id' => 'rm-prod-abc123',
            'service_name' => 'release-manager',
            'scopes' => ['catalog:write', 'releases:read'],
        ];
        return JWT::encode($payload, self::ACTIVE_SECRET, 'HS256');
    }
}
