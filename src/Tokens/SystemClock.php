<?php

declare(strict_types=1);

namespace Rw3iss\AuthServer\Tokens;

use Rw3iss\AuthServer\Contracts\Clock;

final class SystemClock implements Clock
{
    public function now(): int
    {
        return time();
    }
}
