<?php

declare(strict_types=1);

namespace Vendidit\AuthServer\Tokens;

use Vendidit\AuthServer\Contracts\Clock;

final class SystemClock implements Clock
{
    public function now(): int
    {
        return time();
    }
}
