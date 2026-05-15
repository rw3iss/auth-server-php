<?php

declare(strict_types=1);

namespace Vendidit\AuthServer\Tokens;

use Vendidit\AuthServer\Contracts\Clock;

/** Test clock — set the "now" value explicitly. */
final class FixedClock implements Clock
{
    public function __construct(private int $now)
    {
    }

    public function now(): int
    {
        return $this->now;
    }

    public function setNow(int $now): void
    {
        $this->now = $now;
    }

    public function advance(int $seconds): void
    {
        $this->now += $seconds;
    }
}
