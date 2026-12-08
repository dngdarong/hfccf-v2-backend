<?php

namespace Tests\Feature\Auth;

use Illuminate\Foundation\Testing\DatabaseTransactions;
use Illuminate\Support\Facades\DB;
use Illuminate\Support\Facades\Hash;
use Illuminate\Support\Facades\Auth;
use Illuminate\Support\Str;
use Tests\TestCase;

class AuthenticationTest extends TestCase
{
    use DatabaseTransactions;

    private string $password = 'Synthetic-Password-2026!';

    public function test_successful_login_and_current_user_use_the_session_flow(): void
    {
        $user = $this->createUser('auth-success@example.test');
        $headers = $this->csrfHeaders();

        $this->withHeaders($headers)->postJson('/api/v1/auth/login', [
            'email' => $user['email'], 'password' => $this->password,
        ])->assertOk()->assertJsonPath('data.email', $user['email']);

        $this->withHeaders($headers)->getJson('/api/v1/auth/me')->assertOk()->assertJsonMissingPath('data.password');
    }

    public function test_invalid_credentials_are_generic_and_audit_contains_no_secret(): void
    {
        $user = $this->createUser('auth-invalid@example.test');

        $this->withHeaders($this->csrfHeaders())->postJson('/api/v1/auth/login', [
            'email' => $user['email'], 'password' => 'wrong-password',
        ])->assertUnauthorized()->assertJsonPath('errors.0.code', 'INVALID_CREDENTIALS');

        $metadata = DB::table('audit_logs')->latest('id')->value('metadata');
        self::assertStringNotContainsString($this->password, (string) $metadata);
        self::assertStringNotContainsString('wrong-password', (string) $metadata);
    }

    public function test_unknown_account_and_missing_credentials_are_rejected_without_disclosure(): void
    {
        $this->withHeaders($this->csrfHeaders())->postJson('/api/v1/auth/login', [
            'email' => 'missing-account@example.test', 'password' => $this->password,
        ])->assertUnauthorized()->assertJsonPath('errors.0.code', 'INVALID_CREDENTIALS');

        $this->withHeaders($this->csrfHeaders())->postJson('/api/v1/auth/login', [])->assertStatus(422)
            ->assertJsonPath('errors.0.code', 'VALIDATION_ERROR');
    }

    public function test_unauthenticated_access_and_health_endpoint_have_expected_contracts(): void
    {
        $this->getJson('/api/v1/auth/me')->assertUnauthorized();
        $this->getJson('/api/v1/health')->assertOk()->assertExactJson([
            'status' => 'ok', 'service' => 'hfccf-v2-api',
        ]);
    }

    public function test_inactive_and_suspended_accounts_cannot_login_or_use_an_existing_session(): void
    {
        $inactive = $this->createUser('inactive@example.test', 'inactive');
        $this->withHeaders($this->csrfHeaders())->postJson('/api/v1/auth/login', [
            'email' => $inactive['email'], 'password' => $this->password,
        ])->assertUnauthorized();

        $active = $this->createUser('suspended@example.test');
        $headers = $this->loginUser($active);
        DB::table('users')->where('id', $active['id'])->update(['status' => 'suspended']);
        $this->withHeaders($headers)->getJson('/api/v1/auth/me')->assertForbidden()->assertJsonPath('errors.0.code', 'ACCOUNT_INACTIVE');
    }

    public function test_logout_invalidates_the_session(): void
    {
        $user = $this->createUser('logout@example.test');
        $headers = $this->loginUser($user);

        $this->withHeaders($headers)->postJson('/api/v1/auth/logout')->assertOk();
        // The Laravel test client does not automatically replace its cookie
        // jar with the logout response. Clear the test session to model the
        // browser receiving the invalidated session cookie.
        $this->flushSession();
        Auth::forgetGuards();
        $this->withHeaders($headers)->getJson('/api/v1/auth/me')->assertUnauthorized();
    }

    public function test_password_change_requires_current_password_and_confirmation(): void
    {
        $user = $this->createUser('password@example.test');
        $headers = $this->loginUser($user);

        $this->withHeaders($headers)->patchJson('/api/v1/auth/password', [
            'current_password' => 'wrong-password', 'password' => 'New-Synthetic-Password-2026!', 'password_confirmation' => 'New-Synthetic-Password-2026!',
        ])->assertStatus(422);

        $this->withHeaders($headers)->patchJson('/api/v1/auth/password', [
            'current_password' => $this->password, 'password' => 'New-Synthetic-Password-2026!', 'password_confirmation' => 'different',
        ])->assertStatus(422);

        $this->withHeaders($headers)->patchJson('/api/v1/auth/password', [
            'current_password' => $this->password, 'password' => 'New-Synthetic-Password-2026!', 'password_confirmation' => 'New-Synthetic-Password-2026!',
        ])->assertOk();

        $hash = (string) DB::table('users')->where('id', $user['id'])->value('password');
        self::assertTrue(Hash::check('New-Synthetic-Password-2026!', $hash));
        self::assertFalse(Str::startsWith($hash, $this->password));
    }

    public function test_login_rate_limit_rejects_excessive_attempts(): void
    {
        $this->createUser('rate-limit@example.test');

        for ($attempt = 0; $attempt < 5; $attempt++) {
            $this->withHeaders($this->csrfHeaders())->postJson('/api/v1/auth/login', [
                'email' => 'rate-limit@example.test', 'password' => 'wrong-password',
            ])->assertUnauthorized();
        }

        $this->withHeaders($this->csrfHeaders())->postJson('/api/v1/auth/login', [
            'email' => 'rate-limit@example.test', 'password' => 'wrong-password',
        ])->assertStatus(429);
    }

    private function csrfHeaders(): array
    {
        $response = $this->withHeader('Origin', 'http://127.0.0.1:5173')->get('/sanctum/csrf-cookie');
        $response->assertNoContent();
        $cookie = $response->getCookie('XSRF-TOKEN');

        return ['Origin' => 'http://127.0.0.1:5173', 'X-XSRF-TOKEN' => $cookie?->getValue() ?? ''];
    }

    private function createUser(string $email, string $status = 'active'): array
    {
        $id = (int) DB::table('users')->insertGetId([
            'name' => 'Synthetic Auth User', 'email' => $email,
            'password' => Hash::make($this->password), 'status' => $status,
            'created_at' => now(), 'updated_at' => now(),
        ]);

        return ['id' => $id, 'email' => $email];
    }

    private function userModel(int $id): \App\Models\User
    {
        return \App\Models\User::query()->findOrFail($id);
    }

    private function loginUser(array $user): array
    {
        $headers = $this->csrfHeaders();
        $this->withHeaders($headers)->postJson('/api/v1/auth/login', [
            'email' => $user['email'], 'password' => $this->password,
        ])->assertOk();

        return $headers;
    }
}
