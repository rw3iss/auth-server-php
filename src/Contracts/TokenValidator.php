<?php

declare(strict_types=1);

namespace Vendidit\AuthServer\Contracts;

use Vendidit\AuthServer\Domain\Principal;

interface TokenValidator
{
    /**
     * Validate an access (or service) JWT locally and return a typed Principal.
     *
     * Throws:
     *   - TokenExpiredException on exp passed.
     *   - TokenInvalidException on signature / audience / issuer / parse failure
     *     or when a refresh token is presented for auth.
     *   - TokenRevokedException on jti blacklist or per-user `tv` superseded.
     */
    public function validate(string $jwt): Principal;
}
