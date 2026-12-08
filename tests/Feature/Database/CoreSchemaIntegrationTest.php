<?php

namespace Tests\Feature\Database;

use Illuminate\Database\QueryException;
use Illuminate\Foundation\Testing\DatabaseTransactions;
use Illuminate\Support\Facades\DB;
use Tests\TestCase;

class CoreSchemaIntegrationTest extends TestCase
{
    use DatabaseTransactions;

    public function test_invalid_department_foreign_key_is_rejected(): void
    {
        $this->expectSqlState('23503', function (): void {
            DB::table('users')->insert($this->user('fk-invalid@example.test', 999999));
        });
    }

    public function test_department_code_is_unique(): void
    {
        DB::table('departments')->insert(['code' => 'ENG', 'name' => 'English', 'created_at' => now(), 'updated_at' => now()]);
        $this->expectSqlState('23505', function (): void {
            DB::table('departments')->insert(['code' => 'ENG', 'name' => 'Duplicate', 'created_at' => now(), 'updated_at' => now()]);
        });
    }

    public function test_user_email_is_unique(): void
    {
        DB::table('users')->insert($this->user('same@example.test'));
        $this->expectSqlState('23505', function (): void {
            DB::table('users')->insert($this->user('same@example.test'));
        });
    }

    public function test_role_and_permission_keys_are_unique(): void
    {
        DB::table('roles')->insert(['key' => 'sport.admin', 'name' => 'Sport Admin', 'scope' => 'global', 'created_at' => now(), 'updated_at' => now()]);
        $this->expectSqlState('23505', function (): void {
            DB::table('roles')->insert(['key' => 'sport.admin', 'name' => 'Duplicate', 'scope' => 'global', 'created_at' => now(), 'updated_at' => now()]);
        });

        DB::table('permissions')->insert(['key' => 'sport.players.view', 'name' => 'View players', 'created_at' => now(), 'updated_at' => now()]);
        $this->expectSqlState('23505', function (): void {
            DB::table('permissions')->insert(['key' => 'sport.players.view', 'name' => 'Duplicate', 'created_at' => now(), 'updated_at' => now()]);
        });
    }

    public function test_duplicate_role_permission_assignment_is_rejected(): void
    {
        $role = $this->role('duplicate.permission');
        $permission = $this->permission('duplicate.permission');
        DB::table('role_permissions')->insert(['role_id' => $role, 'permission_id' => $permission]);
        $this->expectSqlState('23505', function () use ($role, $permission): void {
            DB::table('role_permissions')->insert(['role_id' => $role, 'permission_id' => $permission]);
        });
    }

    public function test_duplicate_global_role_assignment_is_rejected(): void
    {
        $user = $this->userId('global-role@example.test');
        $role = $this->role('global.assignment');
        DB::table('user_roles')->insert(['user_id' => $user, 'role_id' => $role, 'department_id' => null, 'assigned_by_user_id' => null, 'created_at' => now(), 'updated_at' => now()]);
        $this->expectSqlState('23505', function () use ($user, $role): void {
            DB::table('user_roles')->insert(['user_id' => $user, 'role_id' => $role, 'department_id' => null, 'assigned_by_user_id' => null, 'created_at' => now(), 'updated_at' => now()]);
        });
    }

    public function test_duplicate_department_role_assignment_is_rejected(): void
    {
        $department = $this->department('SPORT');
        $user = $this->userId('department-role@example.test');
        $role = $this->role('department.assignment', $department);
        $assignment = ['user_id' => $user, 'role_id' => $role, 'department_id' => $department, 'assigned_by_user_id' => null, 'created_at' => now(), 'updated_at' => now()];
        DB::table('user_roles')->insert($assignment);
        $this->expectSqlState('23505', function () use ($assignment): void {
            DB::table('user_roles')->insert($assignment);
        });
    }

    public function test_role_scope_constraints_reject_invalid_and_null_values(): void
    {
        $department = $this->department('SCOPE');
        $this->expectSqlState('23514', function () use ($department): void {
            DB::table('roles')->insert(['key' => 'invalid.scope', 'name' => 'Invalid', 'scope' => 'invalid', 'department_id' => null, 'created_at' => now(), 'updated_at' => now()]);
        });
        $this->expectSqlState('23502', function () use ($department): void {
            DB::table('roles')->insert(['key' => 'null.scope', 'name' => 'Null', 'scope' => null, 'department_id' => null, 'created_at' => now(), 'updated_at' => now()]);
        });
        $this->expectSqlState('23514', function () use ($department): void {
            DB::table('roles')->insert(['key' => 'global.with.department', 'name' => 'Invalid global', 'scope' => 'global', 'department_id' => $department, 'created_at' => now(), 'updated_at' => now()]);
        });
        $this->expectSqlState('23514', function (): void {
            DB::table('roles')->insert(['key' => 'department.without.department', 'name' => 'Invalid department', 'scope' => 'department', 'department_id' => null, 'created_at' => now(), 'updated_at' => now()]);
        });
    }

    public function test_audit_actor_is_set_null_when_user_is_deleted(): void
    {
        $user = $this->userId('audit-actor@example.test');
        $audit = DB::table('audit_logs')->insertGetId(['actor_user_id' => $user, 'department_id' => null, 'action' => 'test', 'result' => 'success', 'created_at' => now()]);
        DB::table('users')->where('id', $user)->delete();
        self::assertNull(DB::table('audit_logs')->where('id', $audit)->value('actor_user_id'));
    }

    public function test_department_deletion_is_restricted_when_referenced(): void
    {
        $department = $this->department('RESTRICT');
        DB::table('users')->insert($this->user('department-owner@example.test', $department));
        $this->expectSqlState('23503', function () use ($department): void {
            DB::table('departments')->where('id', $department)->delete();
        });
    }

    private function department(string $code): int
    {
        return (int) DB::table('departments')->insertGetId(['code' => $code, 'name' => $code, 'created_at' => now(), 'updated_at' => now()]);
    }

    private function userId(string $email): int
    {
        return (int) DB::table('users')->insertGetId($this->user($email));
    }

    private function user(string $email, ?int $department = null): array
    {
        return ['department_id' => $department, 'name' => 'Synthetic User', 'email' => $email, 'password' => 'synthetic-only', 'status' => 'active', 'created_at' => now(), 'updated_at' => now()];
    }

    private function role(string $key, ?int $department = null): int
    {
        return (int) DB::table('roles')->insertGetId(['key' => $key, 'name' => $key, 'scope' => $department === null ? 'global' : 'department', 'department_id' => $department, 'created_at' => now(), 'updated_at' => now()]);
    }

    private function permission(string $key): int
    {
        return (int) DB::table('permissions')->insertGetId(['key' => $key, 'name' => $key, 'created_at' => now(), 'updated_at' => now()]);
    }

    private function expectSqlState(string $state, callable $operation): void
    {
        DB::statement('SAVEPOINT constraint_test');
        try {
            $operation();
            self::fail("Expected PostgreSQL SQLSTATE {$state}.");
        } catch (QueryException $exception) {
            self::assertSame($state, $exception->errorInfo[0] ?? null);
        } finally {
            DB::statement('ROLLBACK TO SAVEPOINT constraint_test');
            DB::statement('RELEASE SAVEPOINT constraint_test');
        }
    }
}
