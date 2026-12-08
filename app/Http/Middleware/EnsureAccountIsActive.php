<?php

namespace App\Http\Middleware;

use Closure;
use Illuminate\Http\Request;
use Symfony\Component\HttpFoundation\Response;

class EnsureAccountIsActive
{
    public function handle(Request $request, Closure $next): Response
    {
        $user = $request->user();
        // Reload status from the database so a session created before a
        // suspension cannot continue to authorize requests with stale data.
        $user = $user?->fresh();

        if ($user === null || $user->status !== 'active') {
            return response()->json([
                'data' => null,
                'errors' => [['code' => 'ACCOUNT_INACTIVE', 'message' => 'This account is not active.']],
            ], $user === null ? 401 : 403);
        }

        return $next($request);
    }
}
