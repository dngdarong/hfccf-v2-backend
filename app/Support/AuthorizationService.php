<?php

namespace App\Support;

use App\Models\Role;
use App\Models\User;
use Illuminate\Support\Facades\DB;
use Illuminate\Database\Eloquent\Builder;
use Illuminate\Validation\ValidationException;

final class AuthorizationService
{
    public const PERMISSIONS = [
        'users.read', 'users.create', 'users.update', 'users.status.update', 'users.roles.assign',
        'departments.read', 'roles.read', 'permissions.read',
    ];

    public function can(User $actor, string $permission, ?int $departmentId = null): bool
    {
        if ($actor->status !== 'active' || ! in_array($permission, self::PERMISSIONS, true)) {
            return false;
        }

        return DB::table('user_roles')
            ->join('roles', 'roles.id', '=', 'user_roles.role_id')
            ->join('role_permissions', 'role_permissions.role_id', '=', 'roles.id')
            ->join('permissions', 'permissions.id', '=', 'role_permissions.permission_id')
            ->where('user_roles.user_id', $actor->id)
            ->where('permissions.key', $permission)
            ->where(function ($query) use ($departmentId): void {
                $query->where(function ($global): void {
                    $global->where('roles.scope', 'global')->whereNull('roles.department_id')->whereNull('user_roles.department_id');
                });
                if ($departmentId !== null) {
                    $query->orWhere(function ($department) use ($departmentId): void {
                        $department->where('roles.scope', 'department')->whereColumn('roles.department_id', 'user_roles.department_id')->where('user_roles.department_id', $departmentId);
                    });
                }
            })->exists();
    }

    public function require(User $actor, string $permission, ?int $departmentId = null): void
    {
        if (! $this->can($actor, $permission, $departmentId)) {
            abort(403, 'You are not authorized to perform this action.');
        }
    }

    public function isSuperAdmin(User $actor): bool
    {
        return DB::table('user_roles')->join('roles', 'roles.id', '=', 'user_roles.role_id')
            ->where('user_roles.user_id', $actor->id)->where('roles.key', 'super_admin')
            ->where('roles.scope', 'global')->whereNull('user_roles.department_id')->exists();
    }

    public function scopeDepartment(User $actor): ?int
    {
        if ($this->isSuperAdmin($actor)) {
            return null;
        }

        return $actor->department_id;
    }

    public function applyUserScope(Builder $query, User $actor): Builder
    {
        if (($department = $this->scopeDepartment($actor)) !== null) {
            $query->where('users.department_id', $department);
        }

        return $query;
    }

    public function authorizationData(User $actor): array
    {
        $assignments = DB::table('user_roles')
            ->join('roles', 'roles.id', '=', 'user_roles.role_id')
            ->join('role_permissions', 'role_permissions.role_id', '=', 'roles.id')
            ->join('permissions', 'permissions.id', '=', 'role_permissions.permission_id')
            ->where('user_roles.user_id', $actor->id)
            ->where(function ($query): void {
                $query->where(function ($global): void {
                    $global->where('roles.scope', 'global')->whereNull('roles.department_id')->whereNull('user_roles.department_id');
                })->orWhere(function ($department): void {
                    $department->where('roles.scope', 'department')->whereColumn('roles.department_id', 'user_roles.department_id')->whereNotNull('user_roles.department_id');
                });
            })
            ->get(['roles.id as role_id', 'roles.key as role_key', 'roles.name as role_name', 'roles.scope', 'user_roles.department_id', 'permissions.key as permission']);

        return [
            'roles' => $assignments->map(fn ($row): array => [
                'id' => $row->role_id, 'key' => $row->role_key, 'name' => $row->role_name,
                'scope' => $row->scope, 'department_id' => $row->department_id,
            ])->unique(fn ($row): string => $row['id'].'|'.($row['department_id'] ?? 'global'))->values()->all(),
            'permissions' => $assignments->map(fn ($row): array => [
                'key' => $row->permission, 'scope' => $row->scope, 'department_id' => $row->department_id,
            ])->unique(fn ($row): string => $row['key'].'|'.($row['department_id'] ?? 'global'))->values()->all(),
        ];
    }

    public function validateAssignments(User $actor, User $target, array $assignments): array
    {
        if (! $this->can($actor, 'users.roles.assign', $target->department_id)) {
            abort(403, 'You are not authorized to assign roles for this account.');
        }

        $normalized = [];
        foreach ($assignments as $assignment) {
            $role = Role::query()->find($assignment['role_id'] ?? null);
            $departmentId = isset($assignment['department_id']) ? (int) $assignment['department_id'] : null;
            if ($role === null || ($role->scope === 'global' && $departmentId !== null) || ($role->scope === 'department' && ($departmentId === null || (int) $role->department_id !== $departmentId))) {
                throw ValidationException::withMessages(['roles' => 'Each role assignment must match its role scope.']);
            }
            if ($role->key === 'super_admin' && ($role->scope !== 'global' || $departmentId !== null || ! $this->isSuperAdmin($actor))) {
                abort(403, 'Only a Super Admin may assign the global Super Admin role.');
            }
            if ($departmentId !== null && ! $this->can($actor, 'users.roles.assign', $departmentId)) {
                abort(403, 'Cross-department role assignment is not permitted.');
            }
            if ($departmentId !== null && (int) $target->department_id !== $departmentId) {
                throw ValidationException::withMessages(['roles' => 'A department role must match the user department.']);
            }
            $normalized[$role->id.'|'.($departmentId ?? 'global')] = ['role_id' => $role->id, 'department_id' => $departmentId];
        }

        return array_values($normalized);
    }

    public function replaceAssignments(User $actor, User $target, array $assignments): void
    {
        DB::transaction(function () use ($actor, $target, $assignments): void {
            $this->lockSuperAdminInvariant();
            $lockedTarget = User::query()->whereKey($target->id)->lockForUpdate()->firstOrFail();
            $lockedActor = User::query()->whereKey($actor->id)->lockForUpdate()->firstOrFail();
            if ($lockedActor->id === $lockedTarget->id && ! $this->isSuperAdmin($lockedActor)) {
                abort(403, 'An account cannot modify its own role assignments.');
            }
            $normalized = $this->validateAssignments($lockedActor, $lockedTarget, $assignments);
            $superAdminRoleId = (int) Role::query()->where('key', 'super_admin')->value('id');
            $keepsSuperAdmin = collect($normalized)->contains(fn (array $assignment): bool => (int) $assignment['role_id'] === $superAdminRoleId && $assignment['department_id'] === null);
            if ($this->isSuperAdmin($lockedTarget) && ! $keepsSuperAdmin && User::query()->where('status', 'active')->whereHas('roles', fn ($query) => $query->where('roles.key', 'super_admin'))->count() <= 1) {
                abort(422, 'The last active Super Admin role cannot be removed.');
            }
            $lockedTarget->roles()->detach();
            foreach ($normalized as $assignment) {
                $lockedTarget->roles()->attach($assignment['role_id'], [
                    'department_id' => $assignment['department_id'],
                    'assigned_by_user_id' => $lockedActor->id,
                ]);
            }
        });
    }

    public function preventLastSuperAdminChange(User $actor, User $target, string $newStatus): void
    {
        if ($target->id === $actor->id) {
            abort(422, 'An account cannot change its own status.');
        }
        if ($newStatus !== 'active' && $this->isSuperAdmin($target)) {
            $this->lockSuperAdminInvariant();
            $count = User::query()->where('status', 'active')->whereHas('roles', fn ($query) => $query->where('roles.key', 'super_admin'))->count();
            if ($count <= 1) {
                abort(422, 'The last active Super Admin cannot be suspended.');
            }
        }
    }

    public function lockSuperAdminInvariant(): void
    {
        DB::select("select pg_advisory_xact_lock(hashtext('hfccf_v2_super_admin_invariant'))");
    }
}
