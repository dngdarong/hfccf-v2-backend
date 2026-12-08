<?php

namespace App\Http\Middleware;

use App\Support\AuthorizationService;
use Closure;
use Illuminate\Http\Request;
use Symfony\Component\HttpFoundation\Response;

class RequirePermission
{
    public function __construct(private readonly AuthorizationService $authorization) {}

    public function handle(Request $request, Closure $next, string $permission): Response
    {
        $user = $request->user();
        if ($user === null || ! $this->authorization->can($user, $permission)) {
            return response()->json(['data' => null, 'errors' => [['code' => 'FORBIDDEN', 'message' => 'You are not authorized.']]], 403);
        }

        return $next($request);
    }
}
