<?php

namespace App\Http\Controllers;

use App\Models\User;
use App\Support\AuthorizationService;
use App\Support\SecurityAudit;
use Illuminate\Http\JsonResponse;
use Illuminate\Http\Request;
use Illuminate\Support\Facades\DB;
use Illuminate\Support\Facades\Hash;
use Illuminate\Support\Facades\Gate;
use Illuminate\Validation\Rule;
use Illuminate\Validation\Rules\Password;

class UserManagementController extends Controller
{
    public function __construct(private readonly AuthorizationService $authorization) {}

    public function index(Request $request): JsonResponse
    {
        $actor = $request->user();
        Gate::forUser($actor)->authorize('viewAny', User::class);
        $department = $request->integer('department_id') ?: null;
        if ($department !== null && ! $this->authorization->can($actor, 'users.read', $department)) {
            abort(403, 'You are not authorized to view this department.');
        }
        $this->authorization->require($actor, 'users.read', $department ?? $this->authorization->scopeDepartment($actor));

        $query = User::query()->select(['users.id', 'users.name', 'users.email', 'users.department_id', 'users.status', 'users.created_at'])->with('department');
        $this->authorization->applyUserScope($query, $actor);
        if ($department !== null) {
            $query->where('users.department_id', $department);
        }
        if ($search = trim((string) $request->input('search', ''))) {
            $query->where(fn ($q) => $q->where('users.name', 'ilike', "%{$search}%")->orWhere('users.email', 'ilike', "%{$search}%"));
        }

        $users = $query->orderBy('users.id')->paginate(min((int) $request->input('per_page', 15), 100));
        return response()->json(['data' => collect($users->items())->map(fn (User $user): array => $this->userData($user))->values(), 'meta' => [
            'current_page' => $users->currentPage(), 'per_page' => $users->perPage(), 'total' => $users->total(), 'last_page' => $users->lastPage(),
        ], 'errors' => []]);
    }

    public function store(Request $request): JsonResponse
    {
        $actor = $request->user();
        $validated = $request->validate([
            'name' => ['required', 'string', 'max:255'], 'email' => ['required', 'email', 'max:255', 'unique:users,email'],
            'password' => ['required', 'confirmed', Password::defaults()], 'department_id' => ['nullable', 'integer', 'exists:departments,id'],
            'roles' => ['sometimes', 'array'], 'roles.*.role_id' => ['required_with:roles', 'integer'], 'roles.*.department_id' => ['nullable', 'integer'],
        ]);
        $this->authorization->require($actor, 'users.create', $validated['department_id'] ?? $this->authorization->scopeDepartment($actor));
        if (($validated['department_id'] ?? null) !== null && ! $this->authorization->can($actor, 'users.create', (int) $validated['department_id'])) {
            abort(403, 'You are not authorized to create users in this department.');
        }

        $user = DB::transaction(function () use ($validated, $actor): User {
            $user = new User;
            $user->forceFill(['name' => $validated['name'], 'email' => $validated['email'], 'password' => Hash::make($validated['password']), 'department_id' => $validated['department_id'] ?? null, 'status' => 'active'])->save();
            if (! empty($validated['roles'])) {
                $this->authorization->replaceAssignments($actor, $user, $validated['roles']);
            }
            SecurityAudit::record('user.created', $actor->id, 'success', $user->department_id, $user->id);
            return $user->fresh('department');
        });
        return response()->json(['data' => $this->userData($user), 'errors' => []], 201);
    }

    public function show(Request $request, User $user): JsonResponse
    {
        $this->authorizeTarget($request->user(), $user, 'users.read');
        return response()->json(['data' => $this->userData($user->load('department')), 'errors' => []]);
    }

    public function update(Request $request, User $user): JsonResponse
    {
        $actor = $request->user();
        $this->authorizeTarget($actor, $user, 'users.update');
        $validated = $request->validate(['name' => ['sometimes', 'string', 'max:255'], 'email' => ['sometimes', 'email', 'max:255', Rule::unique('users', 'email')->ignore($user->id)], 'department_id' => ['sometimes', 'nullable', 'integer', 'exists:departments,id']]);
        if (array_key_exists('department_id', $validated) && (int) $validated['department_id'] !== (int) $user->department_id) {
            if (! $this->authorization->isSuperAdmin($actor) || DB::table('user_roles')->where('user_id', $user->id)->whereNotNull('department_id')->exists()) {
                abort(403, 'Department changes require Super Admin authority and no department-scoped assignments.');
            }
        }
        DB::transaction(function () use ($user, $validated, $actor): void {
            $user->forceFill($validated)->save();
            SecurityAudit::record('user.updated', $actor->id, 'success', $user->department_id, $user->id, ['fields' => array_keys($validated)]);
        });
        return response()->json(['data' => $this->userData($user->fresh('department')), 'errors' => []]);
    }

    public function status(Request $request, User $user): JsonResponse
    {
        $actor = $request->user();
        $this->authorizeTarget($actor, $user, 'users.status.update');
        $validated = $request->validate(['status' => ['required', Rule::in(['active', 'inactive', 'suspended'])]]);
        DB::transaction(function () use ($actor, $user, $validated): void {
            $this->authorization->lockSuperAdminInvariant();
            $locked = User::query()->whereKey($user->id)->lockForUpdate()->firstOrFail();
            $lockedActor = User::query()->whereKey($actor->id)->lockForUpdate()->firstOrFail();
            $this->authorization->require($lockedActor, 'users.status.update', $locked->department_id);
            $this->authorization->preventLastSuperAdminChange($lockedActor, $locked, $validated['status']);
            // Status is intentionally excluded from the model's general
            // fillable attributes. It is changed only after this endpoint's
            // authorization, validation and Super Admin invariant checks.
            $locked->forceFill(['status' => $validated['status']])->save();
            SecurityAudit::record('user.status_changed', $lockedActor->id, 'success', $locked->department_id, $locked->id, ['status' => $validated['status']]);
        });
        return response()->json(['data' => $this->userData($user->fresh('department')), 'errors' => []]);
    }

    public function roles(Request $request, User $user): JsonResponse
    {
        $actor = $request->user();
        $this->authorizeTarget($actor, $user, 'users.roles.assign');
        $validated = $request->validate(['roles' => ['required', 'array'], 'roles.*.role_id' => ['required', 'integer'], 'roles.*.department_id' => ['nullable', 'integer']]);
        DB::transaction(function () use ($actor, $user, $validated): void {
            $this->authorization->replaceAssignments($actor, $user, $validated['roles']);
            SecurityAudit::record('user.roles_changed', $actor->id, 'success', $user->department_id, $user->id, ['assignment_count' => count($validated['roles'])]);
        });
        return response()->json(['data' => $this->userData($user->fresh('department')), 'errors' => []]);
    }

    private function authorizeTarget(User $actor, User $target, string $permission): void
    {
        $ability = match ($permission) {
            'users.read' => 'view',
            'users.update' => 'update',
            'users.status.update' => 'changeStatus',
            'users.roles.assign' => 'assignRoles',
            default => null,
        };
        if ($ability !== null) {
            Gate::forUser($actor)->authorize($ability, $target);
        }
        $department = $target->department_id;
        $this->authorization->require($actor, $permission, $department);
    }

    private function userData(User $user): array
    {
        return ['id' => $user->id, 'name' => $user->name, 'email' => $user->email, 'status' => $user->status, 'department' => $user->department === null ? null : ['id' => $user->department->id, 'code' => $user->department->code, 'name' => $user->department->name]];
    }
}
