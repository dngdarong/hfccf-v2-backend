# HFCCF V2 Backend

Laravel REST API for the Hope for Cambodian Children Foundation (HFCCF) V2
selective rebuild.

## Stack

- PHP 8.3+
- Laravel 13.6.0
- Laravel Sanctum 4.3.2
- PostgreSQL 15
- PHPUnit 12.5.23

## Current foundation

- Versioned API under `/api/v1`.
- Sanctum first-party SPA session authentication with CSRF protection.
- Centralized, department-scoped RBAC.
- User Management and department/role/permission metadata APIs.
- Fail-closed database safety validation for testing and development targets.
- Core PostgreSQL schema migrations for departments, users, roles, permissions,
  assignments and audit logs.
- Unicode-safe user data and guarded integration tests.

Sport Player Management and other business modules are planned for later stages.

## Local setup

1. Copy the credential-free template and create a private `.env` file.
2. Configure the approved V2 PostgreSQL target. Do not copy V1 credentials.
3. Install PHP dependencies:

```powershell
composer install
```

4. Start the API on the approved local origin:

```powershell
php artisan serve --host=127.0.0.1 --port=8001
```

Database provisioning, migrations and administrator initialization are controlled
operations. Review `../hfccf-platform/docs/P2B_DATABASE_RUNBOOK.md` and the project safety rules
before executing them. Never use V1 or production databases.

## Testing

Run the guarded test suite against the isolated testing database:

```powershell
php artisan test --no-coverage
```

The suite includes authentication, RBAC, database constraints, concurrency,
administrator bootstrap and Unicode integration coverage.

## Important files

- `routes/api.php` — versioned API routes.
- `app/Support/DatabaseSafetyGuard.php` — database target protection.
- `app/Support/AuthorizationService.php` — centralized permission resolution.
- `database/migrations/` — V2 schema migrations only.
- `tests/` — guarded unit and integration tests.
- `../hfccf-platform/docs/` — shared architecture and operational documentation.

## Security rules

- Do not commit `.env`, `.env.testing`, passwords, keys, tokens, database dumps
  or uploaded files.
- Do not run migrations, seeders or reset commands against V1 or production.
- Do not create permanent administrator credentials in source code.
- Keep `composer.lock` committed for reproducible installations.

## Repository

Local repository branch: `main`.

Remote: `https://github.com/dngdarong/hfccf-v2-backend.git`
