<?php

namespace App\Console\Commands;

use App\Support\BootstrapAdministrator;
use App\Support\DatabaseSafetyGuard;
use Illuminate\Console\Command;
use Throwable;

class BootstrapAdminCommand extends Command
{
    protected $signature = 'hfccf:bootstrap-admin';
    protected $description = 'Interactively initialize V2 reference data and the first Super Admin';

    public function handle(BootstrapAdministrator $bootstrap): int
    {
        try {
            if (app()->environment() !== 'local') {
                throw new \LogicException('Administrator bootstrap is permitted only in the local V2 environment.');
            }
            $environment = DatabaseSafetyGuard::environmentFromFile(base_path('.env'));
            DatabaseSafetyGuard::assertRawEnvironment($environment);
            if (config('database.default') !== 'pgsql') {
                throw new \LogicException('The local V2 default database must be pgsql.');
            }
            DatabaseSafetyGuard::assertResolvedConfiguration('pgsql', config('database.connections.pgsql'), $environment);
            DatabaseSafetyGuard::assertDatabaseIdentity('pgsql', $environment);
            if (! $this->confirm('Initialize the approved local V2 database and create the first Super Admin?', false)) {
                $this->info('Bootstrap cancelled.');
                return self::SUCCESS;
            }
            $name = trim((string) $this->ask('Administrator name'));
            $email = trim((string) $this->ask('Administrator email'));
            $password = (string) $this->secret('Administrator password');
            $confirmation = (string) $this->secret('Confirm administrator password');
            if ($password !== $confirmation) {
                throw new \InvalidArgumentException('Password confirmation does not match.');
            }
            $admin = $bootstrap->provision($name, $email, $password);
            $this->info("V2 reference data initialized and Super Admin created (user ID {$admin->id}).");
            return self::SUCCESS;
        } catch (Throwable $exception) {
            $this->error($exception->getMessage());
            return self::FAILURE;
        }
    }
}
