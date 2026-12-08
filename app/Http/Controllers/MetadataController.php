<?php

namespace App\Http\Controllers;

use App\Support\AuthorizationService;
use Illuminate\Http\JsonResponse;
use Illuminate\Http\Request;
use Illuminate\Support\Facades\DB;

class MetadataController extends Controller
{
    public function __construct(private readonly AuthorizationService $authorization) {}

    public function departments(Request $request): JsonResponse
    {
        $actor = $request->user();
        $this->authorization->require($actor, 'departments.read', $this->authorization->scopeDepartment($actor));
        $query = DB::table('departments')->select(['id', 'code', 'name', 'is_active'])->where('is_active', true)->orderBy('code');
        if (($department = $this->authorization->scopeDepartment($actor)) !== null) {
            $query->where('id', $department);
        }
        return response()->json(['data' => $query->get(), 'errors' => []]);
    }

    public function roles(Request $request): JsonResponse
    {
        $actor = $request->user();
        $this->authorization->require($actor, 'roles.read', $this->authorization->scopeDepartment($actor));
        $query = DB::table('roles')->select(['id', 'key', 'name', 'scope', 'department_id'])->orderBy('key');
        if (($department = $this->authorization->scopeDepartment($actor)) !== null) {
            $query->where('scope', 'department')->where('department_id', $department);
        }
        return response()->json(['data' => $query->get(), 'errors' => []]);
    }

    public function permissions(Request $request): JsonResponse
    {
        $actor = $request->user();
        $this->authorization->require($actor, 'permissions.read', $this->authorization->scopeDepartment($actor));
        $query = DB::table('permissions')->select(['id', 'key', 'name'])->orderBy('key');
        if (($department = $this->authorization->scopeDepartment($actor)) !== null) {
            $query->whereIn('id', DB::table('role_permissions')->join('roles', 'roles.id', '=', 'role_permissions.role_id')->where('roles.scope', 'department')->where('roles.department_id', $department)->pluck('permission_id'));
        }
        return response()->json(['data' => $query->get(), 'errors' => []]);
    }
}
