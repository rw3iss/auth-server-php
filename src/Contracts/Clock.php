<?php

declare(strict_types=1);

namespace Vendidit\AuthServer\Contracts;

interface Clock
{
    /** Current unix epoch seconds. */
    public function now(): int;
}
