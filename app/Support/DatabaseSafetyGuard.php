<?php

namespace App\Support;

use Illuminate\Support\Facades\DB;
use Symfony\Component\Console\Input\InputInterface;
use Throwable;

final class DatabaseSafetyGuard
{
    private const PROTECTED_COMMANDS = [
        'migrate', 'migrate:fresh', 'migrate:refresh', 'migrate:reset',
        'db:wipe', 'db:seed', 'seed:run',
    ];

    public static function environmentFromFile(string $path): array
    {
        if (! is_file($path)) {
            throw new \LogicException('The required private environment file is unavailable.');
        }

        return \Dotenv\Dotenv::createArrayBacked(dirname($path), basename($path))->load();
    }

    public static function assertRawEnvironment(?array $environment = null): void
    {
        $environment ??= self::runtimeEnvironment();
        $policy = self::policy($environment);
        if ($policy === null) {
            throw new \LogicException('Protected database commands require APP_ENV=local or APP_ENV=testing.');
        }
        if (self::value($environment, 'DB_URL') !== '' || self::value($environment, 'DATABASE_URL') !== '') {
            throw new \LogicException('Database URL overrides are not permitted for protected testing commands.');
        }
        if (self::value($environment, 'DB_CONNECTION') !== 'pgsql') {
            throw new \LogicException('Protected testing commands require DB_CONNECTION=pgsql.');
        }
        if (self::value($environment, 'DB_PASSWORD') === '') {
            throw new \LogicException('A dedicated testing database password is required.');
        }
        $username = strtolower(self::value($environment, 'DB_USERNAME'));
        if ($username === '' || in_array($username, ['root', 'postgres', 'administrator'], true)) {
            throw new \LogicException('An elevated or missing database account is not permitted.');
        }
        if ($username !== $policy['username'] || self::value($environment, 'DB_HOST') !== $policy['host'] || self::value($environment, 'DB_PORT') !== $policy['port'] || self::value($environment, 'DB_DATABASE') !== $policy['database']) {
            throw new \LogicException('The raw database target does not match the approved environment policy.');
        }
        foreach ($environment as $key => $value) {
            if (preg_match('/^(DB_(READ|WRITE|SECONDARY)_|DATABASE_URL$)/', (string) $key) && self::stringValue($value) !== '') {
                throw new \LogicException('Secondary database overrides are not permitted.');
            }
        }
    }

    public static function assertResolvedConfiguration(string $connection, array $configuration, ?array $environment = null): void
    {
        $environment ??= self::runtimeEnvironment();
        self::assertRawEnvironment($environment);
        if ($connection !== 'pgsql' || ($configuration['driver'] ?? null) !== 'pgsql') {
            throw new \LogicException('The selected testing connection must be the pgsql connection.');
        }
        $policy = self::policy($environment);
        if ($policy === null) {
            throw new \LogicException('No database policy exists for the current environment.');
        }
        $expected = $policy;
        foreach ($expected as $key => $value) {
            if ((string) ($configuration[$key] ?? '') !== $value) {
                throw new \LogicException("Unsafe testing database {$key}.");
            }
        }
        if (self::stringValue($configuration['url'] ?? '') !== '' || isset($configuration['read']) || isset($configuration['write'])) {
            throw new \LogicException('URL and read/write connection overrides are not permitted.');
        }
        if (in_array(strtolower((string) $configuration['username']), ['root', 'postgres', 'administrator'], true)) {
            throw new \LogicException('An elevated database account is not permitted.');
        }
    }

    public static function assertCommandCanRun(string $command, ?InputInterface $input = null, ?array $database = null, ?array $environment = null, bool $verifyIdentity = true): void
    {
        if (! in_array($command, self::PROTECTED_COMMANDS, true)) {
            return;
        }
        $environment ??= self::runtimeEnvironment();
        if (! in_array(($environment['APP_ENV'] ?? null), ['local', 'testing'], true)) {
            return;
        }
        self::assertRawEnvironment($environment);
        $database ??= config('database');
        if (! is_array($database)) {
            throw new \LogicException('Resolved database configuration is unavailable.');
        }
        $selected = self::selectedConnectionName($input, $database);
        $connections = $database['connections'] ?? [];
        if (! isset($connections[$selected]) || ! is_array($connections[$selected])) {
            throw new \LogicException('The selected database connection is not defined.');
        }
        self::assertResolvedConfiguration($selected, $connections[$selected], $environment);
        if ($verifyIdentity) {
            self::assertDatabaseIdentity($selected, $environment);
        }
    }

    public static function assertTestLifecycleCanRun(?array $database = null, ?array $environment = null, bool $verifyIdentity = true): void
    {
        $environment ??= self::runtimeEnvironment();
        if (($environment['APP_ENV'] ?? null) !== 'testing') {
            throw new \LogicException('Database-backed tests require APP_ENV=testing.');
        }
        self::assertRawEnvironment($environment);
        $database ??= config('database');
        if (! is_array($database)) {
            throw new \LogicException('Resolved database configuration is unavailable.');
        }
        $selected = self::selectedConnectionName(null, $database);
        $configuration = $database['connections'][$selected] ?? null;
        if (! is_array($configuration)) {
            throw new \LogicException('The test database connection is not defined.');
        }
        self::assertResolvedConfiguration($selected, $configuration, $environment);
        if ($verifyIdentity) {
            self::assertDatabaseIdentity($selected, $environment);
        }
    }

    public static function selectedConnectionName(?InputInterface $input, array $database): string
    {
        if ($input !== null && $input->hasParameterOption('--database')) {
            $selected = $input->getParameterOption('--database');
            if (! is_string($selected) || trim($selected) === '') {
                throw new \LogicException('The explicit database connection cannot be determined safely.');
            }
            return trim($selected);
        }
        $default = $database['default'] ?? null;
        if (! is_string($default) || trim($default) === '') {
            throw new \LogicException('The default database connection cannot be determined safely.');
        }
        return trim($default);
    }

    public static function assertDatabaseIdentity(string $connection, ?array $environment = null): void
    {
        if ($connection !== 'pgsql') {
            throw new \LogicException('Runtime identity checks only permit the pgsql connection.');
        }
        try {
            $identity = DB::connection($connection)->selectOne("select current_database() as database_name, current_user as user_name, session_user as session_user, inet_server_port() as server_port, r.rolsuper, r.rolcreatedb, r.rolcreaterole, r.rolreplication, r.rolbypassrls, (select count(*) from pg_auth_members m where m.member = r.oid) as role_memberships, has_database_privilege(current_user, current_database(), 'CONNECT') as can_connect, has_schema_privilege(current_user, 'public', 'USAGE') as schema_usage, has_schema_privilege(current_user, 'public', 'CREATE') as schema_create from pg_roles r where r.rolname = current_user");
        } catch (Throwable $exception) {
            throw new \LogicException('The selected testing database identity could not be verified.', 0, $exception);
        }
        $policy = self::policy($environment ?? self::runtimeEnvironment());
        if ($policy === null) {
            throw new \LogicException('No database policy exists for the current environment.');
        }
        // Docker publishes host ports 5434/5435, but PostgreSQL itself reports
        // its internal listener port 5432 through inet_server_port(). The host
        // port is already validated in the resolved Laravel configuration.
        foreach (['database_name' => $policy['database'], 'user_name' => $policy['username'], 'session_user' => $policy['username'], 'server_port' => 5432] as $key => $value) {
            if ((string) ($identity->{$key} ?? '') !== (string) $value) {
                throw new \LogicException("Unsafe runtime database identity: {$key}.");
            }
        }

        foreach (['rolsuper', 'rolcreatedb', 'rolcreaterole', 'rolreplication', 'rolbypassrls'] as $flag) {
            if (self::databaseBoolean($identity->{$flag} ?? false)) {
                throw new \LogicException("Unsafe PostgreSQL role privilege: {$flag}.");
            }
        }
        if ((int) ($identity->role_memberships ?? -1) !== 0 || ! self::databaseBoolean($identity->can_connect ?? false) || ! self::databaseBoolean($identity->schema_usage ?? false) || ! self::databaseBoolean($identity->schema_create ?? false)) {
            throw new \LogicException('The PostgreSQL application role privileges are not isolated as expected.');
        }
    }

    private static function runtimeEnvironment(): array
    {
        $environment = [];
        foreach (['APP_ENV', 'DB_CONNECTION', 'DB_URL', 'DATABASE_URL', 'DB_PASSWORD', 'DB_USERNAME', 'DB_HOST', 'DB_PORT', 'DB_DATABASE'] as $key) {
            $environment[$key] = getenv($key) === false ? ($_ENV[$key] ?? '') : getenv($key);
        }
        return $environment;
    }

    private static function value(array $environment, string $key): string
    {
        return self::stringValue($environment[$key] ?? '');
    }

    private static function stringValue(mixed $value): string
    {
        return is_scalar($value) ? trim((string) $value) : '';
    }

    private static function databaseBoolean(mixed $value): bool
    {
        return $value === true || $value === 1 || $value === '1' || $value === 't' || $value === 'true';
    }

    private static function policy(array $environment): ?array
    {
        return match ($environment['APP_ENV'] ?? null) {
            'local' => ['host' => '127.0.0.1', 'port' => '5434', 'database' => 'hfccf_v2_dev', 'username' => 'hfccf_v2_dev_user'],
            'testing' => ['host' => '127.0.0.1', 'port' => '5435', 'database' => 'hfccf_v2_testing', 'username' => 'hfccf_v2_test_user'],
            default => null,
        };
    }
}
