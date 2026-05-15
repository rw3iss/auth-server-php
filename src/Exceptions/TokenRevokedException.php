<?php

declare(strict_types=1);

namespace Vendidit\AuthServer\Exceptions;

final class TokenRevokedException extends VenAuthException
{
    public function __construct(string $message = 'Token revoked', ?\Throwable $previous = null)
    {
        parent::__construct($message, 401, $previous);
    }
}
