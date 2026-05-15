<?php

declare(strict_types=1);

namespace Vendidit\AuthServer\Exceptions;

final class NotFoundException extends VenAuthException
{
    public function __construct(string $message = 'Not found', ?\Throwable $previous = null)
    {
        parent::__construct($message, 404, $previous);
    }
}
