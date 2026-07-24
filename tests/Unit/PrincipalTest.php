<?php

declare(strict_types=1);

namespace Rw3iss\AuthServer\Tests\Unit;

use PHPUnit\Framework\TestCase;
use Rw3iss\AuthServer\Domain\ServicePrincipal;
use Rw3iss\AuthServer\Domain\UserPrincipal;

final class PrincipalTest extends TestCase
{
    public function test_user_principal_from_claims_builds_full_record(): void
    {
        $claims = (object) [
            'uid' => 'u1',
            'email' => 'a@b.test',
            'first_name' => 'A',
            'last_name' => 'B',
            'org_id' => 'o1',
            'app_code' => 'app-x',
            'roles' => ['org_manager', 'org_admin'],
            'permissions' => ['x:y'],
            'session_id' => 's1',
            'tv' => 7,
            'jti' => 'j1',
            'exp' => 99999,
        ];
        $p = UserPrincipal::fromClaims($claims);
        $this->assertSame('u1', $p->id);
        $this->assertSame('a@b.test', $p->email);
        $this->assertTrue($p->hasRole('org_manager'));
        $this->assertTrue($p->hasAnyRole('foo', 'org_admin'));
        $this->assertFalse($p->hasAllRoles('org_manager', 'system_admin'));
        $this->assertTrue($p->hasPermission('x:y'));
        $this->assertSame(7, $p->tokenVersion);
        $this->assertSame('app-x', $p->appCode);
        $this->assertFalse($p->isImpersonating());
        $this->assertFalse($p->isSystemAdmin());
    }

    public function test_service_principal_from_claims_builds_with_scopes(): void
    {
        $claims = (object) [
            'client_id' => 'rm-1',
            'service_name' => 'rm',
            'scopes' => ['a', 'b'],
            'jti' => 'j',
            'exp' => 1234,
            'token_type' => 'service',
        ];
        $p = ServicePrincipal::fromClaims($claims);
        $this->assertTrue($p->isService());
        $this->assertFalse($p->isUser());
        $this->assertSame('rm-1', $p->id);
        $this->assertTrue($p->hasScope('b'));
        $this->assertFalse($p->hasScope('c'));
    }

    public function test_impersonation_flag(): void
    {
        $claims = (object) [
            'uid' => 'target',
            'email' => 't@example.com',
            'roles' => [],
            'permissions' => [],
            'imp_uid' => 'admin-1',
            'imp_email' => 'a@example.com',
            'tv' => 0,
        ];
        $p = UserPrincipal::fromClaims($claims);
        $this->assertTrue($p->isImpersonating());
        $this->assertSame('admin-1', $p->impersonatorUserId);
    }
}
