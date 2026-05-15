<?php

declare(strict_types=1);

namespace Vendidit\AuthServer\Exceptions;

final class ValidationException extends VenAuthException
{
    public function __construct(string $message = 'Validation failed', ?\Throwable $previous = null)
    {
        parent::__construct($message, 400, $previous);
    }
}
