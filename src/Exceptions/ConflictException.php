<?php

declare(strict_types=1);

namespace Vendidit\AuthServer\Exceptions;

final class ConflictException extends VenAuthException
{
    public function __construct(string $message = 'Conflict', ?\Throwable $previous = null)
    {
        parent::__construct($message, 409, $previous);
    }
}
