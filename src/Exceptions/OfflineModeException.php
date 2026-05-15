<?php

declare(strict_types=1);

namespace Vendidit\AuthServer\Exceptions;

/**
 * Thrown when a Flow method is invoked while Config::enabled is false.
 *
 * Read-state methods (e.g. AuthClient::isAuthenticated()) silently return
 * false rather than throw; only methods that would otherwise issue a
 * network request raise this, so "I forgot to enable" is loud.
 */
final class OfflineModeException extends VenAuthException
{
    public function __construct(string $operation)
    {
        parent::__construct("auth-php is in offline mode — {$operation} is disabled", 0);
    }
}
