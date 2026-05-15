<?php

declare(strict_types=1);

namespace Vendidit\AuthServer\Http;

use Psr\Http\Client\ClientExceptionInterface;
use Psr\Http\Client\ClientInterface;
use Psr\Http\Message\RequestFactoryInterface;
use Psr\Http\Message\StreamFactoryInterface;
use Psr\Log\LoggerInterface;
use Psr\Log\NullLogger;
use Vendidit\AuthServer\Config;
use Vendidit\AuthServer\Contracts\Transport;
use Vendidit\AuthServer\Exceptions\NetworkException;
use Vendidit\AuthServer\Exceptions\TwoFactorRequiredException;

/**
 * Default Transport implementation. PSR-18 client + PSR-17 factories.
 *
 * Responsibilities:
 *   - Build absolute URLs from Config + path.
 *   - JSON-encode bodies + decode responses.
 *   - Auto-attach the bearer token when an access token is passed in.
 *   - Inject Idempotency-Key on unsafe methods (POST/PUT/PATCH/DELETE)
 *     so retries (when caller chooses to retry) hit the server's idempotency
 *     middleware idempotently. AUTH-PHP-LARAVEL-DESIGN §3.10.
 *   - Redact sensitive fields from any log emission.
 *   - Map non-2xx via ErrorMapper.
 *
 * Note: TwoFactorRequiredException is intentionally NOT thrown by this
 * transport — LoginFlow checks for the `requires_2fa` flag and returns the
 * AuthResponse directly so the caller can prompt the user. ErrorMapper
 * does produce the exception class for callers that prefer the thrown
 * shape, but flows skip the throw on that one specific case.
 */
final class HttpTransport implements Transport
{
    private const SENSITIVE_KEYS = [
        'password',
        'current_password',
        'new_password',
        'two_factor_code',
        'code_verifier',
        'client_secret',
    ];

    public function __construct(
        private readonly Config $config,
        private readonly ClientInterface $http,
        private readonly RequestFactoryInterface $requestFactory,
        private readonly StreamFactoryInterface $streamFactory,
        private readonly LoggerInterface $logger = new NullLogger(),
    ) {
    }

    public function request(
        string $method,
        string $path,
        ?array $body = null,
        array $headers = [],
        ?string $accessToken = null,
    ): array {
        $url = $this->config->endpoint($path);
        $req = $this->requestFactory->createRequest($method, $url);

        // JSON content
        if ($body !== null) {
            $json = json_encode($body, JSON_THROW_ON_ERROR);
            $req = $req->withBody($this->streamFactory->createStream($json));
            $req = $req->withHeader('Content-Type', 'application/json');
        }
        $req = $req->withHeader('Accept', 'application/json');

        // Idempotency-Key on unsafe verbs (RFC 7231 + auth-server middleware).
        if (in_array(strtoupper($method), ['POST', 'PUT', 'PATCH', 'DELETE'], true)) {
            $req = $req->withHeader('Idempotency-Key', self::idempotencyKey());
        }

        // App-code propagation (operator-set, single source of truth).
        if ($this->config->appCode !== null && $this->config->appCode !== '') {
            $req = $req->withHeader('X-App-Code', $this->config->appCode);
        }

        if ($accessToken !== null && $accessToken !== '') {
            $req = $req->withHeader('Authorization', 'Bearer ' . $accessToken);
        }
        foreach ($headers as $name => $value) {
            $req = $req->withHeader($name, $value);
        }

        try {
            $resp = $this->http->sendRequest($req);
        } catch (ClientExceptionInterface $e) {
            $this->logger->warning('auth-php: transport failure', [
                'method' => $method,
                'path' => $path,
                'error' => $e->getMessage(),
            ]);
            throw new NetworkException("network failure on {$method} {$path}: " . $e->getMessage(), $e);
        }

        $status = $resp->getStatusCode();
        $rawBody = (string) $resp->getBody();
        $decoded = null;
        if ($rawBody !== '') {
            try {
                $tmp = json_decode($rawBody, true, 512, JSON_THROW_ON_ERROR);
                if (is_array($tmp)) {
                    $decoded = $tmp;
                }
            } catch (\JsonException) {
                // leave decoded null
            }
        }

        if ($status >= 200 && $status < 300) {
            return $decoded ?? [];
        }

        // Build headers as PSR-7 returns them
        /** @var array<string,list<string>> $h */
        $h = [];
        foreach ($resp->getHeaders() as $name => $values) {
            $h[$name] = $values;
        }

        $exception = ErrorMapper::fromResponse($status, $decoded, $h);
        // Flows that care about requires_2fa intercept before throw — but
        // by default a thrown TwoFactorRequiredException is fine for app-
        // level middleware. We always throw, never swallow.
        throw $exception;
    }

    /** Visible-for-tests: redact sensitive keys before logging. */
    public static function redact(array $payload): array
    {
        foreach (self::SENSITIVE_KEYS as $k) {
            if (array_key_exists($k, $payload)) {
                $payload[$k] = '***';
            }
        }
        return $payload;
    }

    private static function idempotencyKey(): string
    {
        // UUIDv4 via random_bytes; avoids a hard dep on ramsey for the
        // hot path while keeping the dep available for non-hot uses.
        $data = random_bytes(16);
        $data[6] = chr((ord($data[6]) & 0x0f) | 0x40);
        $data[8] = chr((ord($data[8]) & 0x3f) | 0x80);
        return vsprintf('%s%s-%s-%s-%s-%s%s%s', str_split(bin2hex($data), 4));
    }
}
