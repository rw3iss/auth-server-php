<?php

declare(strict_types=1);

namespace Vendidit\AuthServer\Exceptions;

final class InvalidCredentialsException extends VenAuthException
{
    public function __construct(string $message = 'Invalid credentials', ?\Throwable $previous = null)
    {
        parent::__construct($message, 401, $previous);
    }
}
