<?php

declare(strict_types=1);

namespace Vendidit\AuthServer\Exceptions;

final class UnauthorizedException extends VenAuthException
{
    public function __construct(string $message = 'Unauthorized', ?\Throwable $previous = null)
    {
        parent::__construct($message, 401, $previous);
    }
}
