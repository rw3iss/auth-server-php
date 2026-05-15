<?php

declare(strict_types=1);

namespace Vendidit\AuthServer\Tests\Unit;

use Firebase\JWT\JWT;
use PHPUnit\Framework\TestCase;
use Vendidit\AuthServer\AuthClient;
use Vendidit\AuthServer\Cache\NullRevocationCache;
use Vendidit\AuthServer\Config;
use Vendidit\AuthServer\Domain\UserPrincipal;
use Vendidit\AuthServer\Exceptions\InvalidCredentialsException;
use Vendidit\AuthServer\Exceptions\OfflineModeException;
use Vendidit\AuthServer\Exceptions\TokenExpiredException;
use Vendidit\AuthServer\Exceptions\TokenInvalidException;
use Vendidit\AuthServer\Exceptions\UnauthorizedException;
use Vendidit\AuthServer\Http\InMemoryTransport;
use Vendidit\AuthServer\Sessions\InMemorySessionStore;
use Vendidit\AuthServer\Tokens\JwtValidator;
use Vendidit\AuthServer\Tokens\SystemClock;

final class AuthClientTest extends TestCase
{
    private const SECRET = 'unit-test-shared-secret-must-be-long-enough';

    public function test_login_persists_tokens_in_session(): void
    {
        $transport = new InMemoryTransport();
        $transport->on('POST', '/auth/login', $this->loginResponseBody());

        $client = $this->makeClient($transport);
        $resp = $client->login('alice@example.com', 'hunter2');

        $this->assertNotNull($resp->tokens);
        $this->assertSame($resp->tokens->accessToken, $client->session->readAccessToken());
        $this->assertSame($resp->tokens->refreshToken, $client->session->readRefreshToken());

        $sent = $transport->calls[0];
        $this->assertSame('POST', $sent['method']);
        $this->assertSame('/auth/login', $sent['path']);
        $this->assertSame('alice@example.com', $sent['body']['email']);
    }

    public function test_login_includes_app_code_from_config(): void
    {
        $transport = new InMemoryTransport();
        $transport->on('POST', '/auth/login', $this->loginResponseBody());
        $client = $this->makeClient($transport, appCode: 'marketplace-buyer');

        $client->login('alice@example.com', 'pw');

        $this->assertSame('marketplace-buyer', $transport->calls[0]['body']['app_code']);
    }

    public function test_login_invalid_credentials_propagates(): void
    {
        $transport = new InMemoryTransport();
        $transport->onError('POST', '/auth/login', new InvalidCredentialsException('bad pw'));
        $client = $this->makeClient($transport);

        $this->expectException(InvalidCredentialsException::class);
        $client->login('alice@example.com', 'wrong');
    }

    public function test_refresh_writes_new_tokens(): void
    {
        $transport = new InMemoryTransport();
        $transport->on('POST', '/auth/refresh', $this->loginResponseBody(access: 'NEW_ACCESS', refresh: 'NEW_REFRESH'));

        $client = $this->makeClient($transport);
        $client->session->writeTokens(new \Vendidit\AuthServer\Domain\TokenPair('OLD', 'OLD_REFRESH', 'Bearer', 900, '2030-01-01T00:00:00Z'));

        $resp = $client->refresh();

        $this->assertSame('NEW_ACCESS', $resp->tokens?->accessToken);
        $this->assertSame('NEW_REFRESH', $client->session->readRefreshToken());

        $body = $transport->calls[0]['body'];
        $this->assertSame('OLD_REFRESH', $body['refresh_token']);
    }

    public function test_refresh_without_token_throws(): void
    {
        $client = $this->makeClient(new InMemoryTransport());
        $this->expectException(UnauthorizedException::class);
        $client->refresh();
    }

    public function test_logout_clears_session_even_when_server_fails(): void
    {
        $transport = new InMemoryTransport();
        $transport->onError('POST', '/auth/logout', new \Vendidit\AuthServer\Exceptions\NetworkException('boom'));
        $client = $this->makeClient($transport);
        $client->session->writeTokens(new \Vendidit\AuthServer\Domain\TokenPair('A', 'R', 'Bearer', 900, '2030-01-01T00:00:00Z'));

        $client->logout();

        $this->assertNull($client->session->readAccessToken());
        $this->assertNull($client->session->readRefreshToken());
    }

    public function test_authenticated_request_retries_once_after_401_with_refresh(): void
    {
        $transport = new InMemoryTransport();
        $transport->onError('GET', '/protected', new TokenExpiredException('expired'));
        $transport->on('POST', '/auth/refresh', $this->loginResponseBody(access: 'NEW_ACCESS'));
        $transport->on('GET', '/protected', ['ok' => true]);

        $client = $this->makeClient($transport);
        $client->session->writeTokens(new \Vendidit\AuthServer\Domain\TokenPair('STALE', 'GOOD_REFRESH', 'Bearer', 900, '2030-01-01T00:00:00Z'));

        $resp = $client->authenticatedRequest('GET', '/protected');

        $this->assertSame(['ok' => true], $resp);
        $this->assertCount(3, $transport->calls);
        // First call used stale token.
        $this->assertSame('STALE', $transport->calls[0]['accessToken']);
        // Retry used the freshly minted access token.
        $this->assertSame('NEW_ACCESS', $transport->calls[2]['accessToken']);
    }

    public function test_authenticated_request_propagates_when_refresh_fails(): void
    {
        $transport = new InMemoryTransport();
        $transport->onError('GET', '/protected', new TokenExpiredException('expired'));
        $transport->onError('POST', '/auth/refresh', new InvalidCredentialsException('refresh dead'));

        $client = $this->makeClient($transport);
        $client->session->writeTokens(new \Vendidit\AuthServer\Domain\TokenPair('A', 'R', 'Bearer', 900, '2030-01-01T00:00:00Z'));

        $this->expectException(TokenExpiredException::class);
        $client->authenticatedRequest('GET', '/protected');
    }

    public function test_validate_bearer_strips_prefix_and_returns_principal(): void
    {
        $client = $this->makeClient(new InMemoryTransport());
        $jwt = $this->makeAccessToken();

        $principal = $client->validateBearer('Bearer ' . $jwt);
        $this->assertInstanceOf(UserPrincipal::class, $principal);
        $this->assertSame('user-123', $principal->id);
    }

    public function test_validate_bearer_null_or_empty_returns_null(): void
    {
        $client = $this->makeClient(new InMemoryTransport());
        $this->assertNull($client->validateBearer(null));
        $this->assertNull($client->validateBearer(''));
        $this->assertNull($client->validateBearer('Bearer '));
    }

    public function test_offline_mode_blocks_login(): void
    {
        $config = new Config(
            jwtAccessSecret: self::SECRET,
            enabled: false,
        );
        $client = new AuthClient(
            config: $config,
            transport: new InMemoryTransport(),
            validator: new JwtValidator(self::SECRET, cache: new NullRevocationCache()),
            session: new InMemorySessionStore(),
            clock: new SystemClock(),
        );

        $this->expectException(OfflineModeException::class);
        $client->login('alice@example.com', 'pw');
    }

    public function test_2fa_response_is_returned_not_thrown(): void
    {
        $transport = new InMemoryTransport();
        $transport->onError(
            'POST',
            '/auth/login',
            (new \Vendidit\AuthServer\Exceptions\TwoFactorRequiredException('2FA required'))
                ->withServerContext(null, ['requires_2fa' => true]),
        );
        $client = $this->makeClient($transport);

        $resp = $client->login('alice@example.com', 'pw');
        $this->assertTrue($resp->requiresTwoFactor);
        $this->assertNull($resp->tokens);
    }

    /* -------- helpers -------- */

    private function makeClient(InMemoryTransport $transport, ?string $appCode = null): AuthClient
    {
        $config = new Config(
            jwtAccessSecret: self::SECRET,
            appCode: $appCode,
        );
        $validator = new JwtValidator(self::SECRET, cache: new NullRevocationCache());
        return new AuthClient(
            config: $config,
            transport: $transport,
            validator: $validator,
            session: new InMemorySessionStore(),
            clock: new SystemClock(),
        );
    }

    /** @return array<string,mixed> */
    private function loginResponseBody(string $access = 'ACCESS', string $refresh = 'REFRESH'): array
    {
        return [
            'user' => ['id' => 'user-123', 'email' => 'alice@example.com'],
            'tokens' => [
                'access_token' => $access,
                'refresh_token' => $refresh,
                'token_type' => 'Bearer',
                'expires_in' => 900,
                'expires_at' => '2030-01-01T00:00:00Z',
            ],
            'roles' => ['seller'],
            'permissions' => ['orders:create'],
        ];
    }

    private function makeAccessToken(): string
    {
        $now = time();
        $payload = [
            'iss' => 'ven-auth',
            'aud' => 'ven-platform',
            'iat' => $now - 1,
            'nbf' => $now - 1,
            'exp' => $now + 900,
            'jti' => 'jti-x',
            'sub' => 'user-123',
            'uid' => 'user-123',
            'email' => 'alice@example.com',
            'roles' => ['seller'],
            'permissions' => [],
            'token_type' => 'access',
            'tv' => 1,
        ];
        return JWT::encode($payload, self::SECRET, 'HS256');
    }
}
