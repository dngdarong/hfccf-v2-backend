<?php

use Illuminate\Support\Facades\Route;
use App\Http\Controllers\AuthController;
use App\Http\Controllers\MetadataController;
use App\Http\Controllers\UserManagementController;
use App\Http\Middleware\EnsureAccountIsActive;

Route::prefix('v1')->group(function (): void {
    Route::get('health', function () {
        return response()->json([
            'status' => 'ok',
            'service' => 'hfccf-v2-api',
        ]);
    });

    // Authentication endpoints intentionally use the web session and CSRF
    // middleware. Sanctum then authenticates the same first-party session.
    Route::prefix('auth')->middleware('web')->group(function (): void {
        Route::post('login', [AuthController::class, 'login'])->middleware('throttle:auth-login');

        Route::middleware(['auth:sanctum', EnsureAccountIsActive::class])->group(function (): void {
            Route::post('logout', [AuthController::class, 'logout']);
            Route::get('me', [AuthController::class, 'me']);
            Route::patch('password', [AuthController::class, 'changePassword']);
        });
    });

    Route::middleware(['auth:sanctum', EnsureAccountIsActive::class])->group(function (): void {
        Route::apiResource('users', UserManagementController::class)->only(['index', 'store', 'show', 'update']);
        Route::patch('users/{user}/status', [UserManagementController::class, 'status']);
        Route::put('users/{user}/roles', [UserManagementController::class, 'roles']);
        Route::get('departments', [MetadataController::class, 'departments']);
        Route::get('roles', [MetadataController::class, 'roles']);
        Route::get('permissions', [MetadataController::class, 'permissions']);
    });
});

