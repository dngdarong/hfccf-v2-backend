<?php

use Illuminate\Foundation\Application;
use Illuminate\Foundation\Configuration\Exceptions;
use Illuminate\Foundation\Configuration\Middleware;

return Application::configure(basePath: dirname(__DIR__))
    ->withRouting(
        web: __DIR__.'/../routes/web.php',
        api: __DIR__.'/../routes/api.php',
        commands: __DIR__.'/../routes/console.php',
        health: '/up',
    )
    ->withCommands([__DIR__.'/../app/Console/Commands'])
    ->withMiddleware(function (Middleware $middleware): void {
        $middleware->statefulApi();
    })
    ->withExceptions(function (Exceptions $exceptions): void {
        $exceptions->render(function (\Throwable $exception, \Illuminate\Http\Request $request) {
            if ($request->is('api/*')) {
                if ($exception instanceof \Illuminate\Validation\ValidationException) {
                    return response()->json([
                        'data' => null,
                        'errors' => collect($exception->errors())->map(fn (array $messages, string $field): array => [
                            'code' => 'VALIDATION_ERROR', 'field' => $field, 'message' => $messages[0] ?? 'The value is invalid.',
                        ])->values(),
                    ], 422);
                }

                if ($exception instanceof \Illuminate\Auth\AuthenticationException) {
                    return response()->json([
                        'data' => null,
                        'errors' => [['code' => 'UNAUTHENTICATED', 'message' => 'Authentication is required.']],
                    ], 401);
                }

                $status = $exception instanceof \Symfony\Component\HttpKernel\Exception\HttpExceptionInterface
                    ? $exception->getStatusCode()
                    : 500;

                return response()->json([
                    'data' => null,
                    'errors' => [
                        ['code' => $status === 429 ? 'RATE_LIMITED' : 'INTERNAL_ERROR', 'message' => $status === 429 ? 'Too many requests.' : 'An unexpected error occurred.'],
                    ],
                ], $status);
            }

            return null;
        });
    })->create();
