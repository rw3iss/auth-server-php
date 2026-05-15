<?php

declare(strict_types=1);

namespace Vendidit\Auth\Contracts;

interface Clock
{
    /** Current unix epoch seconds. */
    public function now(): int;
}
