<?php

use Illuminate\Database\Migrations\Migration;
use Illuminate\Database\Schema\Blueprint;
use Illuminate\Support\Facades\DB;
use Illuminate\Support\Facades\Schema;

return new class extends Migration
{
    public function up(): void
    {
        Schema::create('user_roles', function (Blueprint $table): void {
            $table->foreignId('user_id')->constrained('users')->cascadeOnDelete();
            $table->foreignId('role_id')->constrained('roles')->restrictOnDelete();
            $table->foreignId('department_id')->nullable()->constrained('departments')->restrictOnDelete();
            $table->foreignId('assigned_by_user_id')->nullable()->constrained('users')->nullOnDelete();
            $table->timestamps();
            $table->index(['user_id', 'department_id']);
        });

        DB::statement('CREATE UNIQUE INDEX user_roles_global_unique ON user_roles (user_id, role_id) WHERE department_id IS NULL');
        DB::statement('CREATE UNIQUE INDEX user_roles_department_unique ON user_roles (user_id, role_id, department_id) WHERE department_id IS NOT NULL');
    }

    public function down(): void
    {
        Schema::dropIfExists('user_roles');
    }
};
