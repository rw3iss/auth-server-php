<?php

declare(strict_types=1);

namespace Vendidit\AuthServer\Exceptions;

final class ServerException extends VenAuthException
{
    public function __construct(string $message = 'Server error', int $status = 500, ?\Throwable $previous = null)
    {
        parent::__construct($message, $status, $previous);
    }
}
