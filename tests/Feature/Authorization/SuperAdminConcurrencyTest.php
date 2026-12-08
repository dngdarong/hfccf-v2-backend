<?php

namespace Tests\Feature\Authorization;

use App\Models\User;
use App\Support\DatabaseSafetyGuard;
use Illuminate\Support\Facades\DB;
use Illuminate\Support\Facades\Hash;
use Tests\TestCase;

class SuperAdminConcurrencyTest extends TestCase
{
    public function test_competing_super_admin_removals_leave_one_active_account(): void
    {
        $suffix = bin2hex(random_bytes(6));
        $firstEmail = "concurrency-first-{$suffix}@example.test";
        $secondEmail = "concurrency-second-{$suffix}@example.test";
        $operatorEmail = "concurrency-operator-{$suffix}@example.test";
        $roleId = (int) DB::table('roles')->where('key', 'super_admin')->value('id');
        $createdRole = false;
        if ($roleId === 0) {
            $roleId = (int) DB::table('roles')->insertGetId(['key' => 'super_admin', 'name' => 'Super Admin', 'scope' => 'global', 'department_id' => null, 'created_at' => now(), 'updated_at' => now()]);
            $createdRole = true;
        }
        $permissionId = (int) DB::table('permissions')->where('key', 'users.status.update')->value('id');
        $createdPermission = false;
        if ($permissionId === 0) {
            $permissionId = (int) DB::table('permissions')->insertGetId(['key' => 'users.status.update', 'name' => 'users.status.update', 'created_at' => now(), 'updated_at' => now()]);
            $createdPermission = true;
        }
        $operatorRoleKey = 'concurrency_operator_'.$suffix;
        $operatorRoleId = (int) DB::table('roles')->insertGetId(['key' => $operatorRoleKey, 'name' => 'Concurrency Operator', 'scope' => 'global', 'department_id' => null, 'created_at' => now(), 'updated_at' => now()]);
        DB::table('role_permissions')->insert(['role_id' => $operatorRoleId, 'permission_id' => $permissionId]);

        $first = User::query()->forceCreate(['name' => 'Concurrency First', 'email' => $firstEmail, 'password' => Hash::make('Synthetic-Password-2026!'), 'status' => 'active']);
        $second = User::query()->forceCreate(['name' => 'Concurrency Second', 'email' => $secondEmail, 'password' => Hash::make('Synthetic-Password-2026!'), 'status' => 'active']);
        $operator = User::query()->forceCreate(['name' => 'Concurrency Operator', 'email' => $operatorEmail, 'password' => Hash::make('Synthetic-Password-2026!'), 'status' => 'active']);
        foreach ([$first, $second] as $user) {
            DB::table('user_roles')->insert(['user_id' => $user->id, 'role_id' => $roleId, 'department_id' => null, 'assigned_by_user_id' => null, 'created_at' => now(), 'updated_at' => now()]);
        }
        DB::table('user_roles')->insert(['user_id' => $operator->id, 'role_id' => $operatorRoleId, 'department_id' => null, 'assigned_by_user_id' => null, 'created_at' => now(), 'updated_at' => now()]);

        $script = tempnam(sys_get_temp_dir(), 'hfccf-super-admin-race-');
        $barrier = tempnam(sys_get_temp_dir(), 'hfccf-super-admin-barrier-');
        @unlink($barrier);
        file_put_contents($script, <<<'PHP'
<?php
require 'vendor/autoload.php';
$app = require 'bootstrap/app.php';
$app->make(Illuminate\Contracts\Console\Kernel::class)->bootstrap();
$targetId = (int) ($argv[1] ?? 0);
$actorId = (int) ($argv[2] ?? 0);
$barrier = (string) ($argv[3] ?? '');
try {
    App\Support\DatabaseSafetyGuard::assertTestLifecycleCanRun($app->make('config')->get('database'));
    $db = Illuminate\Support\Facades\DB::connection('pgsql');
    $db->statement("SET lock_timeout = '3000ms'");
    $started = $barrier.'.'.$targetId;
    file_put_contents($started, 'ready');
    $deadline = microtime(true) + 5;
    while (! is_file($barrier) && microtime(true) < $deadline) { usleep(10000); }
    if (! is_file($barrier)) { throw new RuntimeException('Race barrier was not released.'); }
    $actor = App\Models\User::query()->findOrFail($actorId);
    $target = App\Models\User::query()->findOrFail($targetId);
    $request = Illuminate\Http\Request::create('/api/v1/users/'.$targetId.'/status', 'PATCH', ['status' => 'suspended']);
    $request->setUserResolver(static fn () => $actor);
    $response = $app->make(App\Http\Controllers\UserManagementController::class)->status($request, $target);
    echo $response->getStatusCode() === 200 ? "SUSPENDED\n" : "UNEXPECTED_STATUS: ".$response->getStatusCode()."\n";
} catch (\Throwable $exception) {
    $message = $exception->getMessage().' '.($exception->getPrevious()?->getMessage() ?? '');
    echo str_contains($message, 'last active Super Admin') ? "BLOCKED\n" : "ERROR: ".preg_replace('/[\r\n]+/', ' ', $message)."\n";
    exit(0);
}
PHP
        );

        $processes = [];
        $outputs = [];
        $activeCount = null;
        $suspendedCount = null;
        try {
            foreach ([[$first->id, $operator->id], [$second->id, $operator->id]] as $pair) {
                $pipes = [];
                $processes[] = [$this->startChild($script, $pair[0], $pair[1], $barrier, $pipes), $pipes];
            }
            $deadline = microtime(true) + 5;
            while ((! is_file($barrier.'.'.$first->id) || ! is_file($barrier.'.'.$second->id)) && microtime(true) < $deadline) {
                usleep(10000);
            }
            if (! is_file($barrier.'.'.$first->id) || ! is_file($barrier.'.'.$second->id)) {
                $diagnostics = [];
                foreach ($processes as [$process, $pipes]) {
                    $diagnostics[] = [
                        'stdout' => trim(stream_get_contents($pipes[1])),
                        'stderr' => trim(stream_get_contents($pipes[2])),
                    ];
                    fclose($pipes[1]);
                    fclose($pipes[2]);
                    proc_close($process);
                }
                self::fail('Race children did not reach the synchronization barrier: '.json_encode($diagnostics));
            }
            file_put_contents($barrier, 'go');
            foreach ($processes as [$process, $pipes]) {
                stream_set_timeout($pipes[1], 10);
                stream_set_timeout($pipes[2], 10);
                $stdout = trim(stream_get_contents($pipes[1]));
                $stderr = trim(stream_get_contents($pipes[2]));
                $outputs[] = $stderr === '' ? $stdout : $stdout.' STDERR: '.$stderr;
                fclose($pipes[1]);
                fclose($pipes[2]);
                proc_close($process);
            }
            $activeCount = DB::table('users')->whereIn('id', [$first->id, $second->id])->where('status', 'active')->count();
            $suspendedCount = DB::table('users')->whereIn('id', [$first->id, $second->id])->where('status', 'suspended')->count();
        } finally {
            @unlink($script);
            @unlink($barrier);
            @unlink($barrier.'.'.$first->id);
            @unlink($barrier.'.'.$second->id);
            DB::table('user_roles')->whereIn('user_id', [$first->id, $second->id, $operator->id])->delete();
            DB::table('users')->whereIn('id', [$first->id, $second->id, $operator->id])->delete();
            DB::table('role_permissions')->where(['role_id' => $operatorRoleId, 'permission_id' => $permissionId])->delete();
            DB::table('roles')->whereKey($operatorRoleId)->delete();
            if ($createdRole) {
                DB::table('roles')->whereKey($roleId)->delete();
            }
            if ($createdPermission) {
                DB::table('permissions')->whereKey($permissionId)->delete();
            }
        }

        self::assertCount(2, array_filter($outputs, fn (string $output): bool => in_array($output, ['SUSPENDED', 'BLOCKED'], true)), 'Child outputs: '.json_encode($outputs));
        self::assertSame(1, $activeCount);
        self::assertSame(1, $suspendedCount);
    }

    private function startChild(string $script, int $targetId, int $actorId, string $barrier, array &$pipes): mixed
    {
        $command = escapeshellarg(PHP_BINARY).' '.escapeshellarg($script).' '.escapeshellarg((string) $targetId).' '.escapeshellarg((string) $actorId).' '.escapeshellarg($barrier);
        // Pass the approved private testing environment to each independent
        // process without printing or persisting any secret values.
        $environment = $this->approvedTestingChildEnvironment();
        $process = proc_open($command, [1 => ['pipe', 'w'], 2 => ['pipe', 'w']], $pipes, base_path(), $environment);
        if (! is_resource($process)) {
            self::fail('Unable to start the focused concurrency child process.');
        }
        return $process;
    }

    /**
     * Preserve the complete Windows process environment while explicitly
     * overlaying the approved private testing configuration. Using $_ENV alone
     * can omit SystemRoot/WINDIR and cause Winsock 10106 in child processes.
     */
    private function approvedTestingChildEnvironment(): array
    {
        $inherited = getenv();
        $inherited = is_array($inherited) ? $inherited : [];
        $private = DatabaseSafetyGuard::environmentFromFile(base_path('.env.testing'));
        $environment = array_merge($inherited, $private, [
            'APP_ENV' => 'testing',
            'DB_CONNECTION' => 'pgsql',
            'DB_HOST' => '127.0.0.1',
            'DB_PORT' => '5435',
            'DB_DATABASE' => 'hfccf_v2_testing',
            'DB_USERNAME' => $private['DB_USERNAME'] ?? '',
            'DB_URL' => '',
            'DATABASE_URL' => '',
        ]);

        foreach (array_keys($environment) as $key) {
            if (preg_match('/^DB_(READ|WRITE|SECONDARY)_/', (string) $key)) {
                unset($environment[$key]);
            }
        }

        return array_filter($environment, static fn (mixed $value): bool => is_scalar($value));
    }
}
