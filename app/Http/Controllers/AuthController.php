<?php

namespace App\Http\Controllers;

use App\Models\User;
use App\Support\SecurityAudit;
use App\Support\AuthorizationService;
use Illuminate\Http\JsonResponse;
use Illuminate\Http\Request;
use Illuminate\Support\Facades\Auth;
use Illuminate\Support\Facades\Hash;
use Illuminate\Validation\Rules\Password;

class AuthController extends Controller
{
    public function __construct(private readonly AuthorizationService $authorization) {}
    public function login(Request $request): JsonResponse
    {
        $validated = $request->validate([
            'email' => ['required', 'email'],
            'password' => ['required', 'string'],
        ]);

        $user = User::query()->where('email', $validated['email'])->first();
        if ($user === null || $user->status !== 'active' || ! Hash::check($validated['password'], $user->password)) {
            SecurityAudit::record('auth.login', null, 'failure');

            return response()->json([
                'data' => null,
                'errors' => [['code' => 'INVALID_CREDENTIALS', 'message' => 'The provided credentials are invalid.']],
            ], 401);
        }

        Auth::guard('web')->login($user);
        $request->session()->regenerate();
        SecurityAudit::record('auth.login', $user->id, 'success', $user->department_id);

        return response()->json(['data' => $this->userData($user), 'errors' => []]);
    }

    public function logout(Request $request): JsonResponse
    {
        $user = $request->user();
        if ($user !== null) {
            SecurityAudit::record('auth.logout', $user->id, 'success', $user->department_id);
        }

        Auth::guard('web')->logout();
        $request->session()->invalidate();
        $request->session()->regenerateToken();

        return response()->json(['data' => null, 'errors' => []]);
    }

    public function me(Request $request): JsonResponse
    {
        return response()->json(['data' => $this->userData($request->user()), 'errors' => []]);
    }

    public function changePassword(Request $request): JsonResponse
    {
        $validated = $request->validate([
            'current_password' => ['required', 'string'],
            'password' => ['required', 'string', 'confirmed', Password::defaults()],
        ]);

        $user = $request->user();
        if (! Hash::check($validated['current_password'], $user->password)) {
            return response()->json([
                'data' => null,
                'errors' => [['code' => 'INVALID_CURRENT_PASSWORD', 'message' => 'The current password is incorrect.']],
            ], 422);
        }

        $user->forceFill(['password' => Hash::make($validated['password'])])->save();
        $request->session()->regenerate();
        SecurityAudit::record('auth.password_changed', $user->id, 'success', $user->department_id);

        return response()->json(['data' => null, 'errors' => []]);
    }

    private function userData(User $user): array
    {
        $user->loadMissing('department');

        return [
            'id' => $user->id,
            'name' => $user->name,
            'email' => $user->email,
            'status' => $user->status,
            'department' => $user->department === null ? null : [
                'id' => $user->department->id,
                'code' => $user->department->code,
                'name' => $user->department->name,
            ],
            'roles' => $user->roles()->get(['roles.id', 'roles.key', 'roles.name', 'roles.scope'])->map(fn ($role): array => [
                'id' => $role->id,
                'key' => $role->key,
                'name' => $role->name,
                'scope' => $role->scope,
                'department_id' => $role->pivot->department_id,
            ])->values()->all(),
            'authorization' => $this->authorization->authorizationData($user),
        ];
    }
}
