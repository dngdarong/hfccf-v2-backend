<?php

use Illuminate\Database\Migrations\Migration;
use Illuminate\Database\Schema\Blueprint;
use Illuminate\Support\Facades\DB;
use Illuminate\Support\Facades\Schema;

return new class extends Migration
{
    public function up(): void
    {
        Schema::create('roles', function (Blueprint $table): void {
            $table->id();
            $table->string('key', 100)->unique();
            $table->string('name', 150);
            $table->string('scope', 20)->default('global');
            $table->foreignId('department_id')->nullable()->constrained('departments')->restrictOnDelete();
            $table->timestamps();
            $table->index(['scope', 'department_id']);
        });

        DB::statement("ALTER TABLE roles ADD CONSTRAINT roles_scope_department_check CHECK (scope IS NOT NULL AND scope IN ('global', 'department') AND ((scope = 'global' AND department_id IS NULL) OR (scope = 'department' AND department_id IS NOT NULL)))");
    }

    public function down(): void
    {
        Schema::dropIfExists('roles');
    }
};
