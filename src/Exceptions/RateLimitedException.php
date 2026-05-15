<?php

declare(strict_types=1);

namespace Vendidit\AuthServer\Exceptions;

final class RateLimitedException extends VenAuthException
{
    public function __construct(
        string $message = 'Rate limited',
        public readonly ?int $retryAfterSeconds = null,
        public readonly ?string $scope = null,
        ?\Throwable $previous = null,
    ) {
        parent::__construct($message, 429, $previous);
    }
}
