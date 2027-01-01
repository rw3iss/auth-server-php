<?php

declare(strict_types=1);

namespace Rw3iss\AuthServer\Tests\Unit;

use Firebase\JWT\JWT;
use PHPUnit\Framework\TestCase;
use Rw3iss\AuthServer\Cache\RedisRevocationCache;
use Rw3iss\AuthServer\Contracts\RevocationCache;
use Rw3iss\AuthServer\Domain\UserPrincipal;
use Rw3iss\AuthServer\Exceptions\TokenRevokedException;
use Rw3iss\AuthServer\Tokens\JwtValidator;

final class RevocationTest extends TestCase
{
    private const SECRET = 'shared-secret-must-be-long-enough-32+';

    public function test_ended_sign_in_revokes_every_token_it_issued(): void
    {
        $cache = new RecordingCache(['auth:revoked_sid:s1' => '1']);
        foreach (['j1', 'j2'] as $jti) {
            try {
                $this->validate($cache, ['jti' => $jti, 'sid' => 's1']);
                $this->fail("$jti still validates");
            } catch (TokenRevokedException) {
                $this->addToAssertionCount(1);
            }
        }
        $other = $this->validate($cache, ['jti' => 'j3', 'sid' => 's2']);
        $this->assertInstanceOf(UserPrincipal::class, $other);
        $this->assertSame('s2', $other->signInId);
    }

    public function test_one_bulk_call_reads_every_key(): void
    {
        $cache = new RecordingCache();
        $this->validate($cache, ['jti' => 'j1', 'sid' => 's1']);
        $this->assertSame([['auth:blacklist:j1', 'auth:revoked_sid:s1', 'auth:user_tv:u1']], $cache->calls);
    }

    public function test_token_without_sid_still_validates(): void
    {
        $cache = new RecordingCache();
        $this->validate($cache, ['jti' => 'j1']);
        $this->assertSame([['auth:blacklist:j1', 'auth:user_tv:u1']], $cache->calls);
    }

    public function test_service_token_reads_only_its_own_key(): void
    {
        $cache = new RecordingCache(['auth:user_tv:u1' => '9']);
        $this->validate($cache, ['jti' => 'j1', 'token_type' => 'service', 'client_id' => 'u1']);
        $this->assertSame([['auth:blacklist:j1']], $cache->calls);
    }

    public function test_cache_outage_accepts_the_token(): void
    {
        $this->assertSame('u1', $this->validate(new RecordingCache(fail: true), ['jti' => 'j1', 'sid' => 's1'])->id);
    }

    public function test_redis_cache_uses_one_mget(): void
    {
        $client = new class () {
            /** @var list<list<string>> */
            public array $calls = [];
            /** @param list<string> $keys */
            public function mget(array $keys): mixed
            {
                $this->calls[] = $keys;
                return ['1', false, null]; // phpredis: false, Predis: null
            }
        };
        $this->assertSame(
            ['a' => '1', 'b' => null, 'c' => null],
            (new RedisRevocationCache($client))->getMultiple(['a', 'b', 'c']),
        );
        $this->assertCount(1, $client->calls);
    }

    /** @param array<string,mixed> $claims */
    private function validate(RevocationCache $cache, array $claims): \Rw3iss\AuthServer\Domain\Principal
    {
        $claims += ['iss' => 'ven-auth', 'aud' => 'ven-platform', 'exp' => time() + 900,
            'sub' => 'u1', 'uid' => 'u1', 'token_type' => 'access'];
        return (new JwtValidator(accessSecret: self::SECRET, cache: $cache))
            ->validate(JWT::encode($claims, self::SECRET, 'HS256'));
    }
}

final class RecordingCache implements RevocationCache
{
    /** @var list<list<string>> */
    public array $calls = [];

    /** @param array<string,string> $data */
    public function __construct(private readonly array $data = [], private readonly bool $fail = false)
    {
    }

    public function getMultiple(array $keys): array
    {
        $this->calls[] = $keys;
        if ($this->fail) {
            throw new \RuntimeException('down');
        }
        return array_combine($keys, array_map(fn (string $k): ?string => $this->data[$k] ?? null, $keys));
    }
}
