<?php

namespace Tests\Feature\Unicode;

use App\Models\User;
use Illuminate\Foundation\Testing\DatabaseTransactions;
use Illuminate\Support\Facades\DB;
use Illuminate\Support\Facades\Hash;
use Tests\TestCase;

class UnicodeDataIntegrationTest extends TestCase
{
    use DatabaseTransactions;

    public function test_unicode_names_round_trip_and_scoped_search_preserve_original_values(): void
    {
        $department = $this->department('UNICODE_TEST');
        $actor = $this->user('unicode-actor@example.test');
        $this->grantGlobal($actor, 'unicode_test_admin', ['users.create', 'users.read']);
        $this->actingAs($actor, 'web');

        $khmer = 'សុខ ដារ៉ា';
        $english = 'Sok Dara';
        $mixed = 'សុខ ដារ៉ា (Sok Dara)';

        $created = $this->postJson('/api/v1/users', [
            'name' => $khmer,
            'email' => 'unicode-khmer@example.test',
            'password' => 'Synthetic-Password-2026!',
            'password_confirmation' => 'Synthetic-Password-2026!',
            'department_id' => $department,
        ])->assertCreated()->assertJsonPath('data.name', $khmer)->json('data.id');

        $englishUser = $this->user('unicode-english@example.test', $english, $department);
        $mixedUser = $this->user('unicode-mixed@example.test', $mixed, $department);

        $this->getJson('/api/v1/users/'.$created)
            ->assertOk()
            ->assertJsonPath('data.name', $khmer);

        $this->getJson('/api/v1/users?search=សុខ')
            ->assertOk()
            ->assertJsonPath('meta.total', 2)
            ->assertJsonFragment(['name' => $khmer])
            ->assertJsonFragment(['name' => $mixed]);

        $this->getJson('/api/v1/users?search=sOk dArA')
            ->assertOk()
            ->assertJsonPath('meta.total', 2)
            ->assertJsonFragment(['name' => $english])
            ->assertJsonFragment(['name' => $mixed]);

        self::assertSame($khmer, User::query()->findOrFail($created)->name);
        self::assertSame($english, User::query()->findOrFail($englishUser->id)->name);
        self::assertSame($mixed, User::query()->findOrFail($mixedUser->id)->name);
    }

    private function department(string $code): int
    {
        return (int) DB::table('departments')->insertGetId([
            'code' => $code,
            'name' => $code,
            'created_at' => now(),
            'updated_at' => now(),
        ]);
    }

    private function user(string $email, string $name = 'Synthetic User', ?int $department = null): User
    {
        return User::query()->forceCreate([
            'name' => $name,
            'email' => $email,
            'password' => Hash::make('Synthetic-Password-2026!'),
            'department_id' => $department,
            'status' => 'active',
        ]);
    }

    private function grantGlobal(User $user, string $roleKey, array $permissionKeys): void
    {
        $roleId = (int) DB::table('roles')->insertGetId([
            'key' => $roleKey,
            'name' => $roleKey,
            'scope' => 'global',
            'department_id' => null,
            'created_at' => now(),
            'updated_at' => now(),
        ]);

        foreach ($permissionKeys as $permissionKey) {
            $permissionId = (int) DB::table('permissions')->insertGetId([
                'key' => $permissionKey,
                'name' => $permissionKey,
                'created_at' => now(),
                'updated_at' => now(),
            ]);

            DB::table('role_permissions')->insert([
                'role_id' => $roleId,
                'permission_id' => $permissionId,
            ]);
        }

        DB::table('user_roles')->insert([
            'user_id' => $user->id,
            'role_id' => $roleId,
            'department_id' => null,
            'assigned_by_user_id' => null,
            'created_at' => now(),
            'updated_at' => now(),
        ]);
    }
}
