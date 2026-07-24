<?php

declare(strict_types=1);

namespace Rw3iss\AuthServer\Contracts;

interface Clock
{
    /** Current unix epoch seconds. */
    public function now(): int;
}
