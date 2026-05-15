<?php

declare(strict_types=1);

namespace Vendidit\Auth\Tokens;

use Vendidit\Auth\Contracts\Clock;

final class SystemClock implements Clock
{
    public function now(): int
    {
        return time();
    }
}
