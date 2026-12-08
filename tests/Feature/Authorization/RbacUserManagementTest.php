<?php

namespace Tests\Feature\Authorization;

use App\Models\User;
use App\Support\AuthorizationService;
use Illuminate\Foundation\Testing\DatabaseTransactions;
use Illuminate\Support\Facades\DB;
use Illuminate\Support\Facades\Hash;
use Illuminate\Support\Facades\Auth;
use Tests\TestCase;

class RbacUserManagementTest extends TestCase
{
    use DatabaseTransactions;

    public function test_department_admin_is_scoped_to_its_department(): void
    {
        $sport = $this->department('SPORT');
        $preschool = $this->department('PRESCHOOL');
        $admin = $this->user('sport-admin@example.test', $sport);
        $this->grant($admin, 'sport_admin', 'department', $sport, ['users.read', 'departments.read', 'roles.read', 'permissions.read']);
        $sportUser = $this->user('sport-user@example.test', $sport);
        $preschoolUser = $this->user('preschool-user@example.test', $preschool);
        $this->actingAs($admin, 'web');

        $this->getJson('/api/v1/users')->assertOk()->assertJsonPath('meta.total', 2)->assertJsonMissing(['email' => $preschoolUser->email]);
        $this->getJson('/api/v1/users/'.$sportUser->id)->assertOk();
        $this->getJson('/api/v1/users/'.$preschoolUser->id)->assertForbidden();
        $this->getJson('/api/v1/users?department_id='.$preschool)->assertForbidden();
    }

    public function test_unknown_permission_is_denied_and_metadata_is_scoped(): void
    {
        $sport = $this->department('SPORT');
        $admin = $this->user('metadata-admin@example.test', $sport);
        $this->grant($admin, 'sport_admin', 'department', $sport, ['departments.read', 'roles.read', 'permissions.read']);
        $this->actingAs($admin, 'web');

        self::assertFalse(app(AuthorizationService::class)->can($admin, 'system.root')); 
        $this->getJson('/api/v1/departments')->assertOk()->assertJsonCount(1, 'data');
        $this->getJson('/api/v1/roles')->assertOk()->assertJsonCount(1, 'data');
        $this->getJson('/api/v1/permissions')->assertOk();
    }

    public function test_authorized_creation_hashes_password_and_assigns_department_role(): void
    {
        $sport = $this->department('SPORT');
        $admin = $this->user('creator@example.test', $sport);
        $role = $this->grant($admin, 'sport_admin', 'department', $sport, ['users.create', 'users.roles.assign']);
        $this->actingAs($admin, 'web');

        $response = $this->postJson('/api/v1/users', [
            'name' => 'Created User', 'email' => 'created@example.test', 'password' => 'Synthetic-Password-2026!',
            'password_confirmation' => 'Synthetic-Password-2026!', 'department_id' => $sport,
            'roles' => [['role_id' => $role, 'department_id' => $sport]],
        ]);
        $response->assertCreated()->assertJsonMissingPath('data.password');
        $created = User::query()->where('email', 'created@example.test')->firstOrFail();
        self::assertTrue(Hash::check('Synthetic-Password-2026!', $created->password));
        self::assertSame(1, DB::table('user_roles')->where('user_id', $created->id)->count());
    }

    public function test_cross_department_role_assignment_is_rejected_atomically(): void
    {
        $sport = $this->department('SPORT');
        $preschool = $this->department('PRESCHOOL');
        $admin = $this->user('assigner@example.test', $sport);
        $this->grant($admin, 'sport_admin', 'department', $sport, ['users.roles.assign']);
        $target = $this->user('target@example.test', $sport);
        $preschoolRole = $this->role('preschool_admin', 'department', $preschool);
        $this->actingAs($admin, 'web');

        $this->putJson('/api/v1/users/'.$target->id.'/roles', ['roles' => [['role_id' => $preschoolRole, 'department_id' => $preschool]]])->assertForbidden();
        self::assertSame(0, DB::table('user_roles')->where('user_id', $target->id)->count());
    }

    public function test_only_super_admin_can_assign_super_admin_and_last_one_is_protected(): void
    {
        $sport = $this->department('SPORT');
        $admin = $this->user('ordinary-admin@example.test', $sport);
        $this->grant($admin, 'sport_admin', 'department', $sport, ['users.roles.assign', 'users.status.update']);
        $superRole = $this->role('super_admin', 'global');
        $this->actingAs($admin, 'web');
        $this->putJson('/api/v1/users/'.$admin->id.'/roles', ['roles' => [['role_id' => $superRole, 'department_id' => null]]])->assertForbidden();

        $operator = $this->user('security-operator@example.test');
        $this->grant($operator, 'security_operator', 'global', null, ['users.status.update']);
        $super = $this->user('super@example.test');
        $this->grant($super, 'super_admin', 'global', null, ['users.status.update', 'users.roles.assign']);
        self::assertTrue(app(AuthorizationService::class)->can($operator, 'users.status.update'));
        Auth::forgetGuards();
        $this->actingAs($operator, 'web');
        $this->patchJson('/api/v1/users/'.$super->id.'/status', ['status' => 'suspended'])->assertStatus(422);
    }

    public function test_rejected_self_status_change_and_metadata_without_permission(): void
    {
        $sport = $this->department('SPORT');
        $admin = $this->user('no-status-permission@example.test', $sport);
        $this->grant($admin, 'sport_staff', 'department', $sport, ['users.read']);
        $this->actingAs($admin, 'web');
        $this->patchJson('/api/v1/users/'.$admin->id.'/status', ['status' => 'suspended'])->assertForbidden();
        $this->getJson('/api/v1/permissions')->assertForbidden();
    }

    public function test_permission_and_role_revocation_apply_on_the_next_request_and_me_preserves_scope(): void
    {
        $sport = $this->department('SPORT');
        $admin = $this->user('revocation@example.test', $sport);
        $role = $this->grant($admin, 'revocation_admin', 'department', $sport, ['users.read', 'departments.read']);
        $this->actingAs($admin, 'web');

        $this->getJson('/api/v1/users')->assertOk();
        $me = $this->getJson('/api/v1/auth/me')->assertOk();
        $me->assertJsonPath('data.authorization.permissions.0.scope', 'department');
        $me->assertJsonPath('data.authorization.permissions.0.department_id', $sport);

        DB::table('role_permissions')->where('role_id', $role)->delete();
        $this->getJson('/api/v1/users')->assertForbidden();
        $this->getJson('/api/v1/auth/me')->assertOk()->assertJsonMissing(['key' => 'users.read']);
    }

    public function test_invalid_and_duplicate_role_replacement_is_safe_and_preserves_existing_assignments(): void
    {
        $sport = $this->department('SPORT');
        $admin = $this->user('role-replacement@example.test', $sport);
        $this->grant($admin, 'role_manager', 'department', $sport, ['users.roles.assign', 'users.read']);
        $target = $this->user('role-target@example.test', $sport);
        $validRole = $this->role('sport_staff_valid', 'department', $sport);
        DB::table('user_roles')->insert(['user_id' => $target->id, 'role_id' => $validRole, 'department_id' => $sport, 'created_at' => now(), 'updated_at' => now()]);
        $globalRole = $this->role('global-invalid-scope', 'global');
        $this->actingAs($admin, 'web');

        $this->putJson('/api/v1/users/'.$target->id.'/roles', ['unexpected' => true, 'roles' => [
            ['role_id' => $validRole, 'department_id' => $sport], ['role_id' => $globalRole, 'department_id' => $sport],
        ]])->assertStatus(422);
        self::assertSame(1, DB::table('user_roles')->where('user_id', $target->id)->count());

        $this->putJson('/api/v1/users/'.$target->id.'/roles', ['roles' => [
            ['role_id' => $validRole, 'department_id' => $sport], ['role_id' => $validRole, 'department_id' => $sport],
        ]])->assertOk();
        self::assertSame(1, DB::table('user_roles')->where('user_id', $target->id)->count());
    }

    public function test_authorized_and_unauthorized_updates_status_and_sensitive_fields(): void
    {
        $sport = $this->department('SPORT');
        $preschool = $this->department('PRESCHOOL');
        $admin = $this->user('update-admin@example.test', $sport);
        $this->grant($admin, 'update_admin', 'department', $sport, ['users.update', 'users.status.update', 'users.read']);
        $target = $this->user('update-target@example.test', $sport);
        $other = $this->user('other-target@example.test', $preschool);
        $this->actingAs($admin, 'web');

        $this->patchJson('/api/v1/users/'.$target->id, ['name' => 'Updated', 'status' => 'suspended', 'roles' => ['forbidden']])->assertOk()->assertJsonPath('data.name', 'Updated')->assertJsonMissingPath('data.password');
        $this->patchJson('/api/v1/users/'.$target->id.'/status', ['status' => 'suspended'])->assertOk();
        $this->patchJson('/api/v1/users/'.$target->id.'/status', ['status' => 'invalid'])->assertStatus(422);
        $this->patchJson('/api/v1/users/'.$other->id, ['name' => 'Must not change'])->assertForbidden();
        $this->patchJson('/api/v1/users/'.$admin->id.'/status', ['status' => 'suspended'])->assertStatus(422);
    }

    public function test_administrative_changes_are_audited_without_secrets(): void
    {
        $sport = $this->department('SPORT');
        $admin = $this->user('audit-admin@example.test', $sport);
        $this->grant($admin, 'audit_admin', 'department', $sport, ['users.create', 'users.update', 'users.status.update', 'users.read', 'users.roles.assign']);
        $this->actingAs($admin, 'web');

        $created = $this->postJson('/api/v1/users', ['name' => 'Audited', 'email' => 'audited@example.test', 'password' => 'Synthetic-Password-2026!', 'password_confirmation' => 'Synthetic-Password-2026!', 'department_id' => $sport])->assertCreated()->json('data.id');
        $this->patchJson('/api/v1/users/'.$created, ['name' => 'Audited Updated'])->assertOk();
        $this->patchJson('/api/v1/users/'.$created.'/status', ['status' => 'suspended'])->assertOk();
        $role = $this->role('audited_staff', 'department', $sport);
        $this->putJson('/api/v1/users/'.$created.'/roles', ['roles' => [['role_id' => $role, 'department_id' => $sport]]])->assertOk();
        $otherDepartment = $this->department('PRESCHOOL');
        $other = $this->user('audit-other@example.test', $otherDepartment);
        $this->patchJson('/api/v1/users/'.$other->id, ['name' => 'Must Not Change'])->assertForbidden();

        $logs = DB::table('audit_logs')->where('actor_user_id', $admin->id)->where('resource_id', (string) $created)->get();
        self::assertGreaterThanOrEqual(4, $logs->count());
        self::assertTrue($logs->every(fn ($log): bool => $log->result === 'success' && $log->actor_user_id === $admin->id));
        $serialized = json_encode($logs);
        foreach (['Synthetic-Password-2026!', 'hash-secret', 'token-secret', 'cookie-secret', 'session-secret', 'csrf-secret'] as $secret) {
            self::assertStringNotContainsString($secret, $serialized);
        }
        self::assertSame(0, DB::table('audit_logs')->where('resource_id', (string) $other->id)->where('result', 'success')->count());
    }

    public function test_super_admin_can_manage_authorized_departments_without_bypassing_validation(): void
    {
        $sport = $this->department('SPORT');
        $preschool = $this->department('PRESCHOOL');
        $admin = $this->user('global-admin@example.test');
        $this->grant($admin, 'global_operator', 'global', null, ['users.read', 'users.create', 'users.update', 'users.status.update', 'users.roles.assign', 'departments.read', 'roles.read', 'permissions.read']);
        $target = $this->user('global-target@example.test', $sport);
        $role = $this->role('preschool_staff', 'department', $preschool);
        $this->actingAs($admin, 'web');

        $this->getJson('/api/v1/users')->assertOk()->assertJsonPath('meta.total', 2);
        $this->patchJson('/api/v1/users/'.$target->id, ['name' => 'Global Updated'])->assertOk();
        $this->putJson('/api/v1/users/'.$target->id.'/roles', ['roles' => [['role_id' => $role, 'department_id' => $preschool]]])->assertStatus(422);
        $this->getJson('/api/v1/departments')->assertOk()->assertJsonCount(2, 'data');
        $this->getJson('/api/v1/users?search=Updated')->assertOk()->assertJsonPath('meta.total', 1);
    }

    public function test_inconsistent_stored_assignment_fails_closed(): void
    {
        $sport = $this->department('SPORT');
        $preschool = $this->department('PRESCHOOL');
        $admin = $this->user('inconsistent@example.test', $sport);
        $role = $this->grant($admin, 'inconsistent_role', 'department', $sport, ['users.read']);
        DB::table('user_roles')->where('user_id', $admin->id)->update(['department_id' => $preschool]);
        $this->actingAs($admin, 'web');
        $this->getJson('/api/v1/users')->assertForbidden();
        self::assertSame([], app(AuthorizationService::class)->authorizationData($admin)['permissions']);
    }

    public function test_authenticated_user_without_create_permission_cannot_create_a_user(): void
    {
        $sport = $this->department('SPORT');
        $actor = $this->user('no-create@example.test', $sport);
        $this->grant($actor, 'reader_only', 'department', $sport, ['users.read']);
        $this->actingAs($actor, 'web');

        $this->postJson('/api/v1/users', [
            'name' => 'Unauthorized', 'email' => 'unauthorized-create@example.test',
            'password' => 'Synthetic-Password-2026!', 'password_confirmation' => 'Synthetic-Password-2026!',
            'department_id' => $sport,
        ])->assertForbidden();
        self::assertDatabaseMissing('users', ['email' => 'unauthorized-create@example.test']);
    }

    public function test_multiple_roles_union_permissions_only_within_the_single_department_scope(): void
    {
        $sport = $this->department('SPORT');
        $preschool = $this->department('PRESCHOOL');
        $actor = $this->user('multi-role@example.test', $sport);
        $this->grant($actor, 'sport_reader', 'department', $sport, ['users.read']);
        $this->grant($actor, 'sport_metadata', 'department', $sport, ['roles.read']);
        $preschoolRole = $this->role('preschool_reader', 'department', $preschool);
        $this->actingAs($actor, 'web');

        $this->getJson('/api/v1/users')->assertOk();
        $this->getJson('/api/v1/roles')->assertOk();
        $this->getJson('/api/v1/users?department_id='.$preschool)->assertForbidden();
        $this->putJson('/api/v1/users/'.$actor->id.'/roles', ['roles' => [['role_id' => $preschoolRole, 'department_id' => $preschool]]])->assertForbidden();
        $permissions = $this->getJson('/api/v1/auth/me')->assertOk()->json('data.authorization.permissions');
        self::assertTrue(collect($permissions)->every(fn (array $permission): bool => $permission['scope'] === 'department' && (int) $permission['department_id'] === $sport));
    }

    public function test_roles_metadata_requires_roles_read_permission(): void
    {
        $sport = $this->department('SPORT');
        $actor = $this->user('no-role-metadata@example.test', $sport);
        $this->grant($actor, 'user_reader_only', 'department', $sport, ['users.read']);
        $this->actingAs($actor, 'web');

        $this->getJson('/api/v1/roles')->assertForbidden();
    }

    public function test_authorized_activation_restores_access_and_is_audited(): void
    {
        $sport = $this->department('SPORT');
        $actor = $this->user('activation-admin@example.test', $sport);
        $this->grant($actor, 'activation_admin', 'department', $sport, ['users.status.update', 'users.read']);
        $target = $this->user('inactive-target@example.test', $sport, 'inactive');
        $this->actingAs($actor, 'web');

        $this->getJson('/api/v1/users/'.$target->id)->assertOk();
        $this->patchJson('/api/v1/users/'.$target->id.'/status', ['status' => 'active'])->assertOk()->assertJsonPath('data.status', 'active');
        self::assertSame('active', DB::table('users')->where('id', $target->id)->value('status'));
        self::assertDatabaseHas('audit_logs', ['actor_user_id' => $actor->id, 'resource_id' => (string) $target->id, 'action' => 'user.status_changed', 'result' => 'success']);
    }

    public function test_pagination_and_search_totals_are_department_scoped_across_four_departments(): void
    {
        $departments = [
            $this->department('SPORT'), $this->department('PRESCHOOL'),
            $this->department('ENGLISH'), $this->department('SCHOLARSHIP'),
        ];
        $actor = $this->user('pagination-admin@example.test', $departments[0]);
        $this->grant($actor, 'pagination_admin', 'department', $departments[0], ['users.read']);
        foreach ($departments as $index => $department) {
            for ($user = 1; $user <= 3; $user++) {
                $this->user("page-{$index}-{$user}@example.test", $department);
            }
        }
        $this->actingAs($actor, 'web');

        $this->getJson('/api/v1/users?per_page=2&page=1')->assertOk()->assertJsonPath('meta.total', 4)->assertJsonPath('meta.last_page', 2);
        $this->getJson('/api/v1/users?search=page-0&per_page=1')->assertOk()->assertJsonPath('meta.total', 3)->assertJsonPath('meta.last_page', 3);
        $this->getJson('/api/v1/users?department_id='.$departments[1])->assertForbidden();
    }

    private function department(string $code): int
    {
        return (int) DB::table('departments')->insertGetId(['code' => $code, 'name' => $code, 'created_at' => now(), 'updated_at' => now()]);
    }

    private function user(string $email, ?int $department = null, string $status = 'active'): User
    {
        return User::query()->forceCreate(['name' => 'Synthetic User', 'email' => $email, 'password' => Hash::make('Synthetic-Password-2026!'), 'department_id' => $department, 'status' => $status]);
    }

    private function role(string $key, string $scope, ?int $department = null): int
    {
        $existing = DB::table('roles')->where('key', $key)->first();
        if ($existing !== null) {
            return (int) $existing->id;
        }
        return (int) DB::table('roles')->insertGetId(['key' => $key, 'name' => $key, 'scope' => $scope, 'department_id' => $department, 'created_at' => now(), 'updated_at' => now()]);
    }

    private function grant(User $user, string $key, string $scope, ?int $department, array $permissions): int
    {
        $role = $this->role($key, $scope, $department);
        foreach ($permissions as $permission) {
            $existingPermission = DB::table('permissions')->where('key', $permission)->first();
            $permissionId = $existingPermission === null
                ? (int) DB::table('permissions')->insertGetId(['key' => $permission, 'name' => $permission, 'created_at' => now(), 'updated_at' => now()])
                : (int) $existingPermission->id;
            DB::table('role_permissions')->insert(['role_id' => $role, 'permission_id' => $permissionId]);
        }
        DB::table('user_roles')->insert(['user_id' => $user->id, 'role_id' => $role, 'department_id' => $scope === 'global' ? null : $department, 'assigned_by_user_id' => null, 'created_at' => now(), 'updated_at' => now()]);
        return $role;
    }
}
