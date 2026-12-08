<?php

namespace App\Support;

use App\Models\AuditLog;
use Illuminate\Http\Request;

final class SecurityAudit
{
    public static function record(string $action, ?int $actorId, string $result, ?int $departmentId = null, ?int $resourceId = null, array $metadata = []): void
    {
        /** @var Request|null $request */
        $request = app()->bound('request') ? request() : null;

        AuditLog::query()->create([
            'actor_user_id' => $actorId,
            'department_id' => $departmentId,
            'action' => $action,
            'resource_type' => str_starts_with($action, 'auth.') ? 'authentication' : 'user',
            'resource_id' => $resourceId === null ? null : (string) $resourceId,
            'result' => $result,
            'metadata' => array_filter(array_merge([
                'ip' => $request?->ip(),
                'user_agent' => $request?->userAgent(),
            ], $metadata)),
        ]);
    }
}
