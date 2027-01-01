<?php

declare(strict_types=1);

namespace Rw3iss\AuthServer\Tests\Unit;

use Firebase\JWT\JWT;
use GuzzleHttp\Psr7\HttpFactory;
use GuzzleHttp\Psr7\Response;
use PHPUnit\Framework\TestCase;
use Psr\Http\Client\ClientInterface;
use Psr\Http\Message\RequestInterface;
use Psr\Http\Message\ResponseInterface;
use Psr\SimpleCache\CacheInterface;
use Rw3iss\AuthServer\Exceptions\TokenInvalidException;
use Rw3iss\AuthServer\Keys\JwkSet;
use Rw3iss\AuthServer\Keys\RemoteKeySource;
use Rw3iss\AuthServer\Keys\StaticKeySource;
use Rw3iss\AuthServer\Tokens\FixedClock;
use Rw3iss\AuthServer\Tokens\JwtValidator;

final class PublicKeyValidationTest extends TestCase
{
    private const SECRET = 'shared-secret-must-be-long-enough-32+';

    /** @var array{pem: string, jwk: array<string,string>, public: string} */
    private array $a;
    /** @var array{pem: string, jwk: array<string,string>, public: string} */
    private array $b;

    protected function setUp(): void
    {
        $this->a = self::ecKey('key-a');
        $this->b = self::ecKey('key-b');
    }

    public function test_accepts_a_token_signed_by_a_published_key(): void
    {
        $validator = new JwtValidator(keys: new StaticKeySource(['keys' => [$this->a['jwk']]]));
        $this->assertSame('u1', $validator->validate($this->token($this->a['pem'], 'ES256', 'key-a'))->id);
    }

    public function test_refuses_unknown_missing_and_mismatched_keys(): void
    {
        $validator = new JwtValidator(keys: new StaticKeySource(['keys' => [$this->a['jwk']]]));
        $this->assertRefused($validator, $this->token($this->b['pem'], 'ES256', 'key-b'), 'unknown kid');
        $this->assertRefused($validator, $this->token($this->a['pem'], 'ES256', null), 'no kid');
        $this->assertRefused($validator, $this->token($this->b['pem'], 'ES256', 'key-a'), 'other key, known kid');
    }

    public function test_algorithm_confusion_is_refused(): void
    {
        $keys = new StaticKeySource(['keys' => [$this->a['jwk']]]);
        $forged = [
            'public PEM as HMAC secret' => $this->hmac($this->a['public'], 'HS256', 'key-a'),
            'JWK x as HMAC secret' => $this->hmac($this->a['jwk']['x'], 'HS256', 'key-a'),
            'HMAC labelled ES256' => $this->hmac($this->a['public'], 'ES256', 'key-a'),
            'alg none' => $this->unsigned(),
        ];
        foreach ([new JwtValidator(keys: $keys), new JwtValidator(accessSecret: self::SECRET, keys: $keys)] as $validator) {
            foreach ($forged as $name => $jwt) {
                $this->assertRefused($validator, $jwt, $name);
            }
        }
    }

    public function test_each_algorithm_needs_its_own_configuration(): void
    {
        $es = $this->token($this->a['pem'], 'ES256', 'key-a');
        $hs = $this->token(self::SECRET, 'HS256', null);
        $keys = new StaticKeySource(['keys' => [$this->a['jwk']]]);

        $this->assertRefused(new JwtValidator(keys: $keys), $hs, 'HS256 after the changeover');
        $this->assertRefused(new JwtValidator(accessSecret: self::SECRET), $es, 'ES256 without keys');

        $both = new JwtValidator(accessSecret: self::SECRET, keys: $keys);
        $this->assertSame('u1', $both->validate($es)->id);
        $this->assertSame('u1', $both->validate($hs)->id);
    }

    public function test_a_validator_without_any_key_cannot_be_built(): void
    {
        $this->expectException(\InvalidArgumentException::class);
        new JwtValidator();
    }

    public function test_only_access_token_keys_are_taken_from_the_document(): void
    {
        $good = $this->a['jwk'];
        $keys = JwkSet::accessKeys(['keys' => [
            ['kty' => 'RSA', 'use' => 'sig', 'alg' => 'RS256', 'kid' => 'oidc', 'n' => 'x', 'e' => 'AQAB'],
            ['crv' => 'P-384'] + $good,
            ['use' => 'enc'] + $good,
            ['alg' => 'HS256'] + $good,
            'junk',
            $good,
        ]]);
        $this->assertSame([$good], $keys);
    }

    public function test_remote_keys_are_shared_through_the_cache_and_expire(): void
    {
        $clock = new FixedClock(1000);
        $cache = new ArrayCache();
        $http = $this->http([$this->a['jwk']]);

        $this->assertNotNull($this->remote($http, $cache, $clock)->find('key-a'));
        $this->assertNotNull($this->remote($http, $cache, $clock)->find('key-a'), 'next request');
        $this->assertSame(1, $http->calls);

        $clock->advance(600);
        $this->assertNotNull($this->remote($http, $cache, $clock)->find('key-a'));
        $this->assertSame(2, $http->calls);
    }

    public function test_unknown_kid_refetches_once_per_cooldown(): void
    {
        $clock = new FixedClock(1000);
        $cache = new ArrayCache();
        $http = $this->http([$this->a['jwk']]);
        $this->remote($http, $cache, $clock)->find('key-a');

        $http->keys = [$this->a['jwk'], $this->b['jwk']]; // rotated
        foreach (range(1, 5) as $_) {
            $this->assertNull($this->remote($http, $cache, $clock)->find('key-b'));
        }
        $this->assertSame(1, $http->calls, 'inside the cooldown');

        $clock->advance(30);
        $this->assertNotNull($this->remote($http, $cache, $clock)->find('key-b'));
        foreach (range(1, 5) as $i) {
            $this->assertNull($this->remote($http, $cache, $clock)->find("made-up-$i"));
        }
        $this->assertSame(2, $http->calls);
    }

    public function test_failed_refresh_keeps_old_keys_and_no_keys_refuses(): void
    {
        $clock = new FixedClock(1000);
        $cache = new ArrayCache();
        $http = $this->http([$this->a['jwk']]);
        $this->remote($http, $cache, $clock)->find('key-a');

        $clock->advance(3600);
        foreach ([500, 'not json', '{}'] as $failure) {
            $http->failure = $failure;
            $clock->advance(30);
            $this->assertNotNull($this->remote($http, $cache, $clock)->find('key-a'), (string) $failure);
        }

        $cold = new JwtValidator(keys: $this->remote($http, new ArrayCache(), $clock));
        $this->assertRefused($cold, $this->token($this->a['pem'], 'ES256', 'key-a'), 'no keys at all');
    }

    private function assertRefused(JwtValidator $validator, string $jwt, string $case): void
    {
        try {
            $validator->validate($jwt);
        } catch (TokenInvalidException) {
            $this->addToAssertionCount(1);
            return;
        }
        $this->fail("accepted: $case");
    }

    private function remote(ClientInterface $http, CacheInterface $cache, FixedClock $clock): RemoteKeySource
    {
        return new RemoteKeySource('https://auth.test/.well-known/jwks.json', $http, new HttpFactory(), $cache, clock: $clock);
    }

    /** @param list<array<string,string>> $keys */
    private function http(array $keys): JwksHttpClient
    {
        return new JwksHttpClient($keys);
    }

    /** @return array<string,mixed> */
    private static function claims(): array
    {
        $now = time();
        return ['iss' => 'ven-auth', 'aud' => ['ven-platform'], 'iat' => $now, 'nbf' => $now, 'exp' => $now + 900,
            'jti' => 'j1', 'sid' => 's1', 'sub' => 'u1', 'uid' => 'u1', 'token_type' => 'access'];
    }

    private function token(string $key, string $alg, ?string $kid): string
    {
        return JWT::encode(self::claims(), $key, $alg, $kid);
    }

    /** A token with an HMAC signature, whatever the header says. */
    private function hmac(string $secret, string $alg, string $kid): string
    {
        $head = JWT::urlsafeB64Encode((string) json_encode(['typ' => 'JWT', 'alg' => $alg, 'kid' => $kid]))
            . '.' . JWT::urlsafeB64Encode((string) json_encode(self::claims()));
        return $head . '.' . JWT::urlsafeB64Encode(hash_hmac('sha256', $head, $secret, true));
    }

    private function unsigned(): string
    {
        return JWT::urlsafeB64Encode('{"typ":"JWT","alg":"none"}') . '.'
            . JWT::urlsafeB64Encode((string) json_encode(self::claims())) . '.';
    }

    /** @return array{pem: string, jwk: array<string,string>, public: string} */
    private static function ecKey(string $kid): array
    {
        $key = openssl_pkey_new(['private_key_type' => OPENSSL_KEYTYPE_EC, 'curve_name' => 'prime256v1']);
        openssl_pkey_export($key, $pem);
        $details = openssl_pkey_get_details($key);
        $coordinate = static fn (string $v): string => JWT::urlsafeB64Encode(str_pad($v, 32, "\0", STR_PAD_LEFT));
        return ['pem' => $pem, 'public' => $details['key'], 'jwk' => [
            'kty' => 'EC', 'crv' => 'P-256', 'alg' => 'ES256', 'use' => 'sig', 'kid' => $kid,
            'x' => $coordinate($details['ec']['x']), 'y' => $coordinate($details['ec']['y']),
        ]];
    }
}

final class JwksHttpClient implements ClientInterface
{
    public int $calls = 0;
    public int|string|null $failure = null;

    /** @param list<array<string,string>> $keys */
    public function __construct(public array $keys)
    {
    }

    public function sendRequest(RequestInterface $request): ResponseInterface
    {
        $this->calls++;
        return match (true) {
            is_int($this->failure) => new Response($this->failure),
            is_string($this->failure) => new Response(200, [], $this->failure),
            default => new Response(200, [], (string) json_encode(['keys' => $this->keys])),
        };
    }
}

final class ArrayCache implements CacheInterface
{
    /** @var array<string,mixed> */
    private array $data = [];

    public function get(string $key, mixed $default = null): mixed
    {
        return $this->data[$key] ?? $default;
    }
    public function set(string $key, mixed $value, null|int|\DateInterval $ttl = null): bool
    {
        $this->data[$key] = $value;
        return true;
    }
    public function delete(string $key): bool
    {
        unset($this->data[$key]);
        return true;
    }
    public function clear(): bool
    {
        $this->data = [];
        return true;
    }
    public function getMultiple(iterable $keys, mixed $default = null): iterable
    {
        foreach ($keys as $key) {
            yield $key => $this->get($key, $default);
        }
    }
    public function setMultiple(iterable $values, null|int|\DateInterval $ttl = null): bool
    {
        foreach ($values as $k => $v) {
            $this->set($k, $v);
        }
        return true;
    }
    public function deleteMultiple(iterable $keys): bool
    {
        foreach ($keys as $key) {
            $this->delete($key);
        }
        return true;
    }
    public function has(string $key): bool
    {
        return isset($this->data[$key]);
    }
}
