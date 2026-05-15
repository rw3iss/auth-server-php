<?php

declare(strict_types=1);

namespace Vendidit\AuthServer\Exceptions;

/**
 * Base for every exception this package throws.
 *
 * Carries:
 *   - $code (HTTP status when applicable; 0 for local errors)
 *   - $serverCode (the auth-server's "code" envelope field, e.g. TOKEN_EXPIRED)
 *   - $details (parsed body envelope; never assume keys)
 *
 * Never put the server's HTTP body verbatim into Exception::$message — many
 * apps log/display message directly. The server's message is for engineers;
 * the human-readable message lives in $details when present.
 */
abstract class VenAuthException extends \RuntimeException
{
    /** @var array<string,mixed> */
    protected array $details = [];

    protected ?string $serverCode = null;

    public function getServerCode(): ?string
    {
        return $this->serverCode;
    }

    /** @return array<string,mixed> */
    public function getDetails(): array
    {
        return $this->details;
    }

    public function withServerContext(?string $serverCode, array $details): self
    {
        $this->serverCode = $serverCode;
        $this->details = $details;
        return $this;
    }
}
