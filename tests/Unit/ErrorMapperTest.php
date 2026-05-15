<?php

declare(strict_types=1);

namespace Vendidit\AuthServer\Tests\Unit;

use PHPUnit\Framework\TestCase;
use Vendidit\AuthServer\Exceptions\ConflictException;
use Vendidit\AuthServer\Exceptions\ForbiddenException;
use Vendidit\AuthServer\Exceptions\InvalidCredentialsException;
use Vendidit\AuthServer\Exceptions\NotFoundException;
use Vendidit\AuthServer\Exceptions\RateLimitedException;
use Vendidit\AuthServer\Exceptions\ServerException;
use Vendidit\AuthServer\Exceptions\TokenExpiredException;
use Vendidit\AuthServer\Exceptions\TokenRevokedException;
use Vendidit\AuthServer\Exceptions\TwoFactorRequiredException;
use Vendidit\AuthServer\Exceptions\UnauthorizedException;
use Vendidit\AuthServer\Exceptions\ValidationException;
use Vendidit\AuthServer\Http\ErrorMapper;

final class ErrorMapperTest extends TestCase
{
    public function test_400_maps_to_validation_exception(): void
    {
        $e = ErrorMapper::fromResponse(400, ['code' => 'BAD_INPUT', 'message' => 'email missing']);
        $this->assertInstanceOf(ValidationException::class, $e);
        $this->assertSame('BAD_INPUT', $e->getServerCode());
        $this->assertSame('email missing', $e->getMessage());
    }

    public function test_401_with_token_expired_code_maps_to_token_expired(): void
    {
        $e = ErrorMapper::fromResponse(401, ['code' => 'TOKEN_EXPIRED', 'message' => 'expired']);
        $this->assertInstanceOf(TokenExpiredException::class, $e);
    }

    public function test_401_with_token_revoked_maps_to_token_revoked(): void
    {
        $e = ErrorMapper::fromResponse(401, ['code' => 'TOKEN_REVOKED', 'message' => 'revoked']);
        $this->assertInstanceOf(TokenRevokedException::class, $e);
    }

    public function test_401_invalid_credentials_maps_to_invalid_credentials(): void
    {
        $e = ErrorMapper::fromResponse(401, ['code' => 'INVALID_CREDENTIALS', 'message' => 'no']);
        $this->assertInstanceOf(InvalidCredentialsException::class, $e);
    }

    public function test_401_with_requires_2fa_flag_maps_to_two_factor_required(): void
    {
        $e = ErrorMapper::fromResponse(401, ['requires_2fa' => true, 'message' => 'TOTP needed']);
        $this->assertInstanceOf(TwoFactorRequiredException::class, $e);
    }

    public function test_401_generic_falls_to_unauthorized(): void
    {
        $e = ErrorMapper::fromResponse(401, ['code' => 'WHATEVER', 'message' => 'no']);
        $this->assertInstanceOf(UnauthorizedException::class, $e);
    }

    public function test_403_maps_to_forbidden(): void
    {
        $e = ErrorMapper::fromResponse(403, ['code' => 'FORBIDDEN', 'message' => 'no perm']);
        $this->assertInstanceOf(ForbiddenException::class, $e);
    }

    public function test_404_maps_to_not_found(): void
    {
        $e = ErrorMapper::fromResponse(404, ['code' => 'NOT_FOUND', 'message' => 'no']);
        $this->assertInstanceOf(NotFoundException::class, $e);
    }

    public function test_409_maps_to_conflict(): void
    {
        $e = ErrorMapper::fromResponse(409, ['code' => 'DUPLICATE_EMAIL', 'message' => 'taken']);
        $this->assertInstanceOf(ConflictException::class, $e);
    }

    public function test_429_extracts_retry_after_header(): void
    {
        $e = ErrorMapper::fromResponse(
            429,
            ['code' => 'RATE_LIMITED', 'message' => 'slow down', 'details' => ['scope' => 'account']],
            ['retry-after' => ['60']],
        );
        $this->assertInstanceOf(RateLimitedException::class, $e);
        /** @var RateLimitedException $e */
        $this->assertSame(60, $e->retryAfterSeconds);
        $this->assertSame('account', $e->scope);
    }

    public function test_500_maps_to_server_exception(): void
    {
        $e = ErrorMapper::fromResponse(500, ['code' => 'INTERNAL', 'message' => 'oops']);
        $this->assertInstanceOf(ServerException::class, $e);
        $this->assertSame(500, $e->getCode());
    }

    public function test_legacy_error_envelope_shape_is_parsed(): void
    {
        $e = ErrorMapper::fromResponse(400, ['error' => ['code' => 'X', 'message' => 'legacy']]);
        $this->assertInstanceOf(ValidationException::class, $e);
        $this->assertSame('X', $e->getServerCode());
        $this->assertSame('legacy', $e->getMessage());
    }

    public function test_unparseable_body_falls_back_to_status_message(): void
    {
        $e = ErrorMapper::fromResponse(500, null);
        $this->assertInstanceOf(ServerException::class, $e);
        $this->assertStringContainsString('500', $e->getMessage());
    }
}
