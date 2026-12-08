<?php

namespace Tests;

use App\Support\DatabaseSafetyGuard;
use Illuminate\Foundation\Testing\TestCase as BaseTestCase;

abstract class TestCase extends BaseTestCase
{
    public function createApplication()
    {
        // Raw checks run before Laravel bootstraps. The parent method boots the
        // application; resolved configuration and runtime identity are checked
        // before Laravel's parent setUp() reaches setUpTraits().
        $environment = DatabaseSafetyGuard::environmentFromFile(dirname(__DIR__).'/.env.testing');
        DatabaseSafetyGuard::assertRawEnvironment($environment);
        $app = parent::createApplication();
        DatabaseSafetyGuard::assertTestLifecycleCanRun($app->make('config')->get('database'));

        return $app;
    }
}
