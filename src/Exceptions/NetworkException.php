<?php

declare(strict_types=1);

namespace Vendidit\AuthServer\Exceptions;

final class NetworkException extends VenAuthException
{
    public function __construct(string $message = 'Network failure', ?\Throwable $previous = null)
    {
        parent::__construct($message, 0, $previous);
    }
}
