<?php

declare(strict_types=1);

namespace Vendidit\AuthServer\Exceptions;

/**
 * Note: LoginFlow does NOT raise this by default. The server returns 401
 * with `{requires_2fa: true}` and the flow returns the response so the
 * caller can prompt for the TOTP code. The exception class exists for
 * middleware that prefers to model the case as a thrown error.
 */
final class TwoFactorRequiredException extends VenAuthException
{
    public function __construct(string $message = 'Two-factor authentication required', ?\Throwable $previous = null)
    {
        parent::__construct($message, 401, $previous);
    }
}
