<?php

declare(strict_types=1);

namespace Vendidit\AuthServer\Exceptions;

final class TokenInvalidException extends VenAuthException
{
    public function __construct(string $message = 'Token invalid', ?\Throwable $previous = null)
    {
        parent::__construct($message, 401, $previous);
    }
}
