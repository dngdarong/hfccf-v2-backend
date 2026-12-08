<?php

namespace App\Support;

use App\Models\AuditLog;
use App\Models\User;
use Illuminate\Support\Facades\DB;
use Illuminate\Support\Facades\Hash;
use Illuminate\Validation\Rule;
use Illuminate\Validation\Rules\Password;
use Illuminate\Support\Facades\Validator;
use RuntimeException;

final class BootstrapAdministrator
{
    public const DEPARTMENTS = [
        'SPORT' => 'Sport', 'PRESCHOOL' => 'Preschool', 'ENGLISH' => 'English', 'SCHOLARSHIP' => 'Scholarship',
    ];

    public const PERMISSIONS = AuthorizationService::PERMISSIONS;

    public function provision(string $name, string $email, string $password): User
    {
        $validated = Validator::make(compact('name', 'email', 'password'), [
            'name' => ['required', 'string', 'max:255'],
            'email' => ['required', 'email', 'max:255'],
            'password' => ['required', Password::defaults()],
        ])->validate();

        return DB::transaction(function () use ($validated): User {
            if (User::query()->where('email', $validated['email'])->exists()) {
                throw new RuntimeException('An account with this email already exists.');
            }
            if (DB::table('user_roles')->join('roles', 'roles.id', '=', 'user_roles.role_id')->where('roles.key', 'super_admin')->where('roles.scope', 'global')->whereNull('user_roles.department_id')->exists()) {
                throw new RuntimeException('A global Super Admin already exists; bootstrap is already complete.');
            }

            $departments = $this->ensureDepartments();
            $permissions = $this->ensurePermissions();
            $roles = $this->ensureRoles($departments);
            foreach ($roles as $roleId) {
                foreach ($permissions as $permissionId) {
                    DB::table('role_permissions')->insertOrIgnore(['role_id' => $roleId, 'permission_id' => $permissionId]);
                }
            }

            $admin = new User;
            $admin->forceFill([
                'name' => $validated['name'], 'email' => $validated['email'],
                'password' => Hash::make($validated['password']), 'department_id' => null, 'status' => 'active',
            ])->save();
            DB::table('user_roles')->insert([
                'user_id' => $admin->id, 'role_id' => $roles['super_admin'], 'department_id' => null,
                'assigned_by_user_id' => null, 'created_at' => now(), 'updated_at' => now(),
            ]);
            AuditLog::query()->create([
                'actor_user_id' => null, 'department_id' => null, 'action' => 'admin.bootstrap',
                'resource_type' => 'user', 'resource_id' => (string) $admin->id, 'result' => 'success',
                'metadata' => ['reference_data_initialized' => true],
            ]);

            return $admin->fresh(['roles', 'department']);
        });
    }

    private function ensureDepartments(): array
    {
        $ids = [];
        foreach (self::DEPARTMENTS as $code => $name) {
            $department = DB::table('departments')->where('code', $code)->first();
            if ($department !== null && $department->name !== $name) {
                throw new RuntimeException("Department reference conflict for {$code}.");
            }
            $ids[$code] = $department?->id ?? DB::table('departments')->insertGetId(['code' => $code, 'name' => $name, 'is_active' => true, 'created_at' => now(), 'updated_at' => now()]);
        }
        return $ids;
    }

    private function ensurePermissions(): array
    {
        $ids = [];
        foreach (self::PERMISSIONS as $key) {
            $permission = DB::table('permissions')->where('key', $key)->first();
            if ($permission !== null && $permission->name !== $key) {
                throw new RuntimeException("Permission reference conflict for {$key}.");
            }
            $ids[$key] = $permission?->id ?? DB::table('permissions')->insertGetId(['key' => $key, 'name' => $key, 'created_at' => now(), 'updated_at' => now()]);
        }
        return $ids;
    }

    private function ensureRoles(array $departments): array
    {
        $definitions = [
            'super_admin' => ['name' => 'Super Admin', 'scope' => 'global', 'department_id' => null],
            'sport_admin' => ['name' => 'Sport Admin', 'scope' => 'department', 'department_id' => $departments['SPORT']],
            'preschool_admin' => ['name' => 'Preschool Admin', 'scope' => 'department', 'department_id' => $departments['PRESCHOOL']],
            'english_admin' => ['name' => 'English Admin', 'scope' => 'department', 'department_id' => $departments['ENGLISH']],
            'scholarship_admin' => ['name' => 'Scholarship Admin', 'scope' => 'department', 'department_id' => $departments['SCHOLARSHIP']],
        ];
        $ids = [];
        foreach ($definitions as $key => $definition) {
            $role = DB::table('roles')->where('key', $key)->first();
            if ($role !== null && ($role->scope !== $definition['scope'] || (int) $role->department_id !== (int) $definition['department_id'])) {
                throw new RuntimeException("Role reference conflict for {$key}.");
            }
            $ids[$key] = $role?->id ?? DB::table('roles')->insertGetId(['key' => $key, ...$definition, 'created_at' => now(), 'updated_at' => now()]);
        }
        return $ids;
    }
}
