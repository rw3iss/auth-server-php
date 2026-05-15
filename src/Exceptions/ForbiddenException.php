<?php

declare(strict_types=1);

namespace Vendidit\AuthServer\Exceptions;

final class ForbiddenException extends VenAuthException
{
    public function __construct(string $message = 'Forbidden', ?\Throwable $previous = null)
    {
        parent::__construct($message, 403, $previous);
    }
}
