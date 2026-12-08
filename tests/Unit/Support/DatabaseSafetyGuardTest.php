<?php

namespace Tests\Unit\Support;

use App\Support\DatabaseSafetyGuard;
use PHPUnit\Framework\TestCase;
use Symfony\Component\Console\Input\ArrayInput;

class DatabaseSafetyGuardTest extends TestCase
{
    public function test_explicit_pgsql_testing_connection_is_accepted(): void
    {
        DatabaseSafetyGuard::assertCommandCanRun('migrate', new ArrayInput(['--database' => 'pgsql']), $this->database(), $this->environment(), false);
        $this->addToAssertionCount(1);
    }

    public function test_default_pgsql_testing_connection_is_accepted_without_option(): void
    {
        DatabaseSafetyGuard::assertCommandCanRun('migrate', new ArrayInput([]), $this->database(), $this->environment(), false);
        $this->addToAssertionCount(1);
    }

    public function test_development_policy_accepts_only_the_development_target(): void
    {
        $environment = [
            'APP_ENV' => 'local', 'DB_CONNECTION' => 'pgsql', 'DB_URL' => '', 'DATABASE_URL' => '',
            'DB_PASSWORD' => 'synthetic-only', 'DB_USERNAME' => 'hfccf_v2_dev_user',
            'DB_HOST' => '127.0.0.1', 'DB_PORT' => '5434', 'DB_DATABASE' => 'hfccf_v2_dev',
        ];
        $database = $this->database();
        $database['default'] = 'pgsql';
        $database['connections']['pgsql'] = ['driver' => 'pgsql', 'host' => '127.0.0.1', 'port' => '5434', 'database' => 'hfccf_v2_dev', 'username' => 'hfccf_v2_dev_user', 'url' => ''];
        DatabaseSafetyGuard::assertCommandCanRun('migrate', new ArrayInput([]), $database, $environment, false);
        $this->addToAssertionCount(1);
    }

    public function test_development_database_cannot_be_selected_from_testing_environment(): void
    {
        $database = $this->database();
        $database['connections']['pgsql']['port'] = '5434';
        $database['connections']['pgsql']['database'] = 'hfccf_v2_dev';
        $database['connections']['pgsql']['username'] = 'hfccf_v2_dev_user';
        $this->expectException(\LogicException::class);
        DatabaseSafetyGuard::assertCommandCanRun('migrate', new ArrayInput(['--database' => 'pgsql']), $database, $this->environment(), false);
    }

    public function test_explicit_mysql_connection_is_rejected(): void
    {
        $this->expectException(\LogicException::class);
        DatabaseSafetyGuard::assertCommandCanRun('migrate', new ArrayInput(['--database' => 'mysql']), $this->database(), $this->environment(), false);
    }

    public function test_unknown_connection_is_rejected(): void
    {
        $this->expectException(\LogicException::class);
        DatabaseSafetyGuard::assertCommandCanRun('migrate', new ArrayInput(['--database' => 'unknown']), $this->database(), $this->environment(), false);
    }

    public function test_unsafe_database_name_is_rejected(): void
    {
        $database = $this->database();
        $database['connections']['pgsql']['database'] = 'hfccf_v2_dev';
        $this->expectException(\LogicException::class);
        DatabaseSafetyGuard::assertCommandCanRun('migrate', new ArrayInput(['--database' => 'pgsql']), $database, $this->environment(), false);
    }

    public function test_unsafe_host_port_or_username_is_rejected(): void
    {
        $database = $this->database();
        $database['connections']['pgsql']['host'] = 'localhost';
        $this->expectException(\LogicException::class);
        DatabaseSafetyGuard::assertCommandCanRun('migrate', new ArrayInput(['--database' => 'pgsql']), $database, $this->environment(), false);
    }

    public function test_url_override_is_rejected(): void
    {
        $environment = $this->environment();
        $environment['DB_URL'] = 'postgresql://unsafe';
        $this->expectException(\LogicException::class);
        DatabaseSafetyGuard::assertCommandCanRun('migrate', new ArrayInput(['--database' => 'pgsql']), $this->database(), $environment, false);
    }

    public function test_secondary_override_is_rejected(): void
    {
        $environment = $this->environment();
        $environment['DB_READ_HOST'] = '127.0.0.1';
        $this->expectException(\LogicException::class);
        DatabaseSafetyGuard::assertCommandCanRun('migrate', new ArrayInput(['--database' => 'pgsql']), $this->database(), $environment, false);
    }

    public function test_missing_password_is_rejected(): void
    {
        $environment = $this->environment();
        $environment['DB_PASSWORD'] = '';
        $this->expectException(\LogicException::class);
        DatabaseSafetyGuard::assertRawEnvironment($environment);
    }

    public function test_non_testing_migration_behavior_is_not_changed(): void
    {
        $environment = [
            'APP_ENV' => 'local', 'DB_CONNECTION' => 'pgsql', 'DB_URL' => '', 'DATABASE_URL' => '',
            'DB_PASSWORD' => 'synthetic-only', 'DB_USERNAME' => 'hfccf_v2_dev_user',
            'DB_HOST' => '127.0.0.1', 'DB_PORT' => '5434', 'DB_DATABASE' => 'hfccf_v2_dev',
        ];
        $database = $this->database();
        $database['connections']['pgsql'] = ['driver' => 'pgsql', 'host' => '127.0.0.1', 'port' => '5434', 'database' => 'hfccf_v2_dev', 'username' => 'hfccf_v2_dev_user', 'url' => ''];
        DatabaseSafetyGuard::assertCommandCanRun('migrate', new ArrayInput(['--database' => 'pgsql']), $database, $environment, false);
        $this->addToAssertionCount(1);
    }

    public function test_non_database_commands_are_not_blocked(): void
    {
        DatabaseSafetyGuard::assertCommandCanRun('route:list', new ArrayInput([]), null, [], false);
        $this->addToAssertionCount(1);
    }

    public function test_missing_default_connection_is_rejected_fail_closed(): void
    {
        $database = $this->database();
        $database['default'] = '';
        $this->expectException(\LogicException::class);
        DatabaseSafetyGuard::assertCommandCanRun('migrate', new ArrayInput([]), $database, $this->environment(), false);
    }

    public function test_test_lifecycle_rejects_an_unsafe_resolved_connection_before_traits(): void
    {
        $database = $this->database();
        $database['connections']['pgsql']['database'] = 'hfccf_v2_dev';
        $this->expectException(\LogicException::class);
        DatabaseSafetyGuard::assertTestLifecycleCanRun($database, $this->environment(), false);
    }

    public function test_test_case_places_guarded_bootstrap_before_parent_setup(): void
    {
        $source = file_get_contents(dirname(__DIR__, 2).'/TestCase.php');
        self::assertNotFalse($source);
        self::assertLessThan(strpos($source, 'parent::createApplication()'), strpos($source, 'DatabaseSafetyGuard::assertRawEnvironment()'));
        self::assertGreaterThan(strpos($source, 'parent::createApplication()'), strpos($source, 'DatabaseSafetyGuard::assertTestLifecycleCanRun'));
    }

    private function environment(): array
    {
        return [
            'APP_ENV' => 'testing',
            'DB_CONNECTION' => 'pgsql',
            'DB_URL' => '',
            'DATABASE_URL' => '',
            'DB_PASSWORD' => 'synthetic-only',
            'DB_USERNAME' => 'hfccf_v2_test_user',
            'DB_HOST' => '127.0.0.1',
            'DB_PORT' => '5435',
            'DB_DATABASE' => 'hfccf_v2_testing',
        ];
    }

    private function database(): array
    {
        return [
            'default' => 'pgsql',
            'connections' => [
                'pgsql' => [
                    'driver' => 'pgsql',
                    'host' => '127.0.0.1',
                    'port' => '5435',
                    'database' => 'hfccf_v2_testing',
                    'username' => 'hfccf_v2_test_user',
                    'password' => 'synthetic-only',
                    'url' => '',
                ],
                'mysql' => ['driver' => 'mysql'],
            ],
        ];
    }
}
