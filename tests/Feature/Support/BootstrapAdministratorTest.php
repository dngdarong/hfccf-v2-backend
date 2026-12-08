<?php

namespace Tests\Feature\Support;

use App\Support\BootstrapAdministrator;
use Illuminate\Foundation\Testing\DatabaseTransactions;
use Illuminate\Support\Facades\DB;
use Illuminate\Support\Facades\Hash;
use RuntimeException;
use Tests\TestCase;

class BootstrapAdministratorTest extends TestCase
{
    use DatabaseTransactions;

    public function test_bootstrap_initializes_reference_data_and_secure_super_admin(): void
    {
        $admin = app(BootstrapAdministrator::class)->provision('Synthetic Owner', 'bootstrap-synthetic@example.test', 'Synthetic-Password-2026!');

        self::assertCount(4, DB::table('departments')->whereIn('code', ['SPORT', 'PRESCHOOL', 'ENGLISH', 'SCHOLARSHIP'])->get());
        self::assertCount(8, DB::table('permissions')->whereIn('key', BootstrapAdministrator::PERMISSIONS)->get());
        self::assertDatabaseHas('users', ['id' => $admin->id, 'email' => 'bootstrap-synthetic@example.test', 'department_id' => null, 'status' => 'active']);
        self::assertTrue(Hash::check('Synthetic-Password-2026!', $admin->password));
        self::assertDatabaseHas('roles', ['key' => 'super_admin', 'scope' => 'global', 'department_id' => null]);
        self::assertDatabaseHas('user_roles', ['user_id' => $admin->id, 'department_id' => null]);
        self::assertDatabaseHas('audit_logs', ['action' => 'admin.bootstrap', 'resource_id' => (string) $admin->id, 'result' => 'success']);
        self::assertStringNotContainsString('Synthetic-Password', json_encode(DB::table('audit_logs')->where('action', 'admin.bootstrap')->get()));
    }

    public function test_bootstrap_rejects_duplicate_initialization_without_resetting_password(): void
    {
        $service = app(BootstrapAdministrator::class);
        $first = $service->provision('Synthetic Owner', 'duplicate-synthetic@example.test', 'Synthetic-Password-2026!');

        $this->expectException(RuntimeException::class);
        $this->expectExceptionMessage('already complete');
        $service->provision('Another Owner', 'another-synthetic@example.test', 'Another-Synthetic-Password-2026!');

        self::assertTrue(Hash::check('Synthetic-Password-2026!', $first->fresh()->password));
    }

    public function test_bootstrap_rejects_conflicting_reference_data(): void
    {
        DB::table('departments')->insert(['code' => 'SPORT', 'name' => 'Unexpected Sport', 'is_active' => true, 'created_at' => now(), 'updated_at' => now()]);

        $this->expectException(RuntimeException::class);
        $this->expectExceptionMessage('Department reference conflict');
        app(BootstrapAdministrator::class)->provision('Synthetic Owner', 'conflict-synthetic@example.test', 'Synthetic-Password-2026!');
    }
}
