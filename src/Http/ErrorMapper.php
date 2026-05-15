<?php

declare(strict_types=1);

namespace Vendidit\AuthServer\Http;

use Vendidit\AuthServer\Exceptions\ConflictException;
use Vendidit\AuthServer\Exceptions\ForbiddenException;
use Vendidit\AuthServer\Exceptions\InvalidCredentialsException;
use Vendidit\AuthServer\Exceptions\NotFoundException;
use Vendidit\AuthServer\Exceptions\RateLimitedException;
use Vendidit\AuthServer\Exceptions\ServerException;
use Vendidit\AuthServer\Exceptions\TokenExpiredException;
use Vendidit\AuthServer\Exceptions\TokenInvalidException;
use Vendidit\AuthServer\Exceptions\TokenRevokedException;
use Vendidit\AuthServer\Exceptions\TwoFactorRequiredException;
use Vendidit\AuthServer\Exceptions\UnauthorizedException;
use Vendidit\AuthServer\Exceptions\ValidationException;
use Vendidit\AuthServer\Exceptions\VenAuthException;

/**
 * Map (HTTP status, error envelope) → typed exception subclass.
 *
 * The auth-server envelope (pkg/shared/errors.WriteAPIError):
 *   { "code": "TOKEN_EXPIRED", "message": "...", "details": {...}, "request_id": "..." }
 *
 * Some endpoints (legacy) use { "error": { "code", "message" } } — we
 * defensively parse both shapes.
 */
final class ErrorMapper
{
    /**
     * Build the appropriate exception. Caller is responsible for throwing.
     *
     * @param array<string,mixed>|null $body decoded JSON body (or null on parse failure)
     * @param array<string,list<string>> $headers HTTP response headers
     */
    public static function fromResponse(int $status, ?array $body, array $headers = []): VenAuthException
    {
        $envelope = self::parseEnvelope($body);
        $code = $envelope['code'];
        $message = $envelope['message'] ?? "request failed with status {$status}";

        // requires_2fa is returned as 401 with the body flag (not error envelope)
        if ($status === 401 && is_array($body) && ($body['requires_2fa'] ?? false) === true) {
            $e = new TwoFactorRequiredException($message);
            $e->withServerContext($code, $envelope['details']);
            return $e;
        }

        $exception = match (true) {
            $status === 400 => new ValidationException($message),
            $status === 401 => self::map401($code, $message),
            $status === 403 => new ForbiddenException($message),
            $status === 404 => new NotFoundException($message),
            $status === 409 => new ConflictException($message),
            $status === 429 => self::map429($message, $headers, $envelope['details']),
            $status >= 500 => new ServerException($message, $status),
            default => new ServerException($message, $status),
        };
        $exception->withServerContext($code, $envelope['details']);
        return $exception;
    }

    private static function map401(?string $code, string $message): VenAuthException
    {
        return match (strtoupper((string) $code)) {
            'TOKEN_EXPIRED' => new TokenExpiredException($message),
            'TOKEN_INVALID', 'INVALID_TOKEN' => new TokenInvalidException($message),
            'TOKEN_REVOKED' => new TokenRevokedException($message),
            'INVALID_CREDENTIALS' => new InvalidCredentialsException($message),
            default => new UnauthorizedException($message),
        };
    }

    /**
     * @param array<string,list<string>> $headers
     * @param array<string,mixed>        $details
     */
    private static function map429(string $message, array $headers, array $details): RateLimitedException
    {
        $retry = null;
        foreach ($headers as $name => $values) {
            if (strtolower($name) === 'retry-after' && isset($values[0])) {
                $retry = (int) $values[0];
                break;
            }
        }
        $scope = null;
        if (isset($details['scope']) && is_string($details['scope'])) {
            $scope = $details['scope'];
        }
        return new RateLimitedException($message, $retry, $scope);
    }

    /**
     * @param array<string,mixed>|null $body
     * @return array{code:?string,message:?string,details:array<string,mixed>}
     */
    private static function parseEnvelope(?array $body): array
    {
        if (!is_array($body)) {
            return ['code' => null, 'message' => null, 'details' => []];
        }
        if (isset($body['code']) || isset($body['message'])) {
            return [
                'code' => isset($body['code']) ? (string) $body['code'] : null,
                'message' => isset($body['message']) ? (string) $body['message'] : null,
                'details' => isset($body['details']) && is_array($body['details']) ? $body['details'] : [],
            ];
        }
        if (isset($body['error']) && is_array($body['error'])) {
            $err = $body['error'];
            return [
                'code' => isset($err['code']) ? (string) $err['code'] : null,
                'message' => isset($err['message']) ? (string) $err['message'] : null,
                'details' => isset($err['details']) && is_array($err['details']) ? $err['details'] : [],
            ];
        }
        return ['code' => null, 'message' => null, 'details' => []];
    }
}
