<?php

namespace Tests\Feature;

use App\Models\User;
use App\Services\TwoFactorService;
use Illuminate\Foundation\Testing\RefreshDatabase;
use Tests\TestCase;

class AuthTest extends TestCase
{
    use RefreshDatabase;

    protected function setUp(): void
    {
        parent::setUp();
        $this->seedPlans();
    }

    public function test_register_creates_user_grants_free_credits_and_starts_session(): void
    {
        $r = $this->postJson('/api/v1/auth/register', ['name' => 'Ada <b>L</b>', 'email' => 'ADA@example.com',
            'password' => 'correct-horse-1', 'password_confirmation' => 'correct-horse-1']);
        $r->assertCreated()->assertJsonPath('user.email', 'ada@example.com')->assertJsonPath('user.plan.slug', 'free')
            ->assertJsonPath('user.credits_balance', 100)->assertJsonPath('user.name', 'Ada L');
        $this->getJson('/api/v1/auth/me')->assertOk()->assertJsonPath('user.email', 'ada@example.com');
    }

    public function test_weak_password_and_duplicate_email_rejected(): void
    {
        $this->postJson('/api/v1/auth/register', ['name' => 'X', 'email' => 'x@example.com', 'password' => 'short', 'password_confirmation' => 'short'])
            ->assertStatus(422)->assertJsonPath('code', 'validation_failed');
        User::factory()->create(['email' => 'dup@example.com']);
        $this->postJson('/api/v1/auth/register', ['name' => 'X', 'email' => 'dup@example.com', 'password' => 'correct-horse-1', 'password_confirmation' => 'correct-horse-1'])
            ->assertStatus(422);
    }

    public function test_login_logout_and_bad_credentials(): void
    {
        User::factory()->create(['email' => 'u@example.com', 'password' => 'correct-horse-1']);
        $this->postJson('/api/v1/auth/login', ['email' => 'u@example.com', 'password' => 'wrong'])->assertStatus(422)->assertJsonPath('code', 'invalid_credentials');
        $this->postJson('/api/v1/auth/login', ['email' => 'u@example.com', 'password' => 'correct-horse-1'])->assertOk();
        $this->postJson('/api/v1/auth/logout')->assertNoContent();
    }

    public function test_login_is_rate_limited(): void
    {
        User::factory()->create(['email' => 'u@example.com']);
        for ($i = 0; $i < 5; $i++) {
            $this->postJson('/api/v1/auth/login', ['email' => 'u@example.com', 'password' => 'nope']);
        }
        $this->postJson('/api/v1/auth/login', ['email' => 'u@example.com', 'password' => 'nope'])->assertStatus(429);
    }

    public function test_unauthenticated_requests_get_401(): void
    {
        $this->getJson('/api/v1/auth/me')->assertStatus(401)->assertJsonPath('code', 'unauthenticated');
        $this->getJson('/api/v1/files')->assertStatus(401);
    }

    public function test_suspended_user_cannot_login(): void
    {
        $u = User::factory()->create(['email' => 's@example.com', 'password' => 'correct-horse-1']);
        $u->forceFill(['status' => 'suspended'])->save();
        $this->postJson('/api/v1/auth/login', ['email' => 's@example.com', 'password' => 'correct-horse-1'])->assertStatus(403);
    }

    public function test_two_factor_enrolment_and_login_challenge(): void
    {
        $u = User::factory()->create(['email' => 'tf@example.com', 'password' => 'correct-horse-1']);
        $tf = app(TwoFactorService::class);
        $secret = $this->actingAs($u)->postJson('/api/v1/account/two-factor')->assertOk()->json('secret');
        $this->postJson('/api/v1/account/two-factor/confirm', ['code' => '000000'])->assertStatus(422);
        $codes = $this->postJson('/api/v1/account/two-factor/confirm', ['code' => $tf->code($secret)])->assertOk()->json('recovery_codes');
        $this->assertCount(8, $codes);
        $this->app['auth']->forgetGuards();

        $this->postJson('/api/v1/auth/login', ['email' => 'tf@example.com', 'password' => 'correct-horse-1'])->assertStatus(423)->assertJsonPath('code', 'two_factor_required');
        $this->postJson('/api/v1/auth/login', ['email' => 'tf@example.com', 'password' => 'correct-horse-1', 'code' => '123456'])->assertStatus(422);
        $this->postJson('/api/v1/auth/login', ['email' => 'tf@example.com', 'password' => 'correct-horse-1', 'code' => $tf->code($secret)])->assertOk();
        // recovery codes are single-use
        $this->app['auth']->forgetGuards();
        $this->postJson('/api/v1/auth/login', ['email' => 'tf@example.com', 'password' => 'correct-horse-1', 'code' => $codes[0]])->assertOk();
        $this->app['auth']->forgetGuards();
        $this->postJson('/api/v1/auth/login', ['email' => 'tf@example.com', 'password' => 'correct-horse-1', 'code' => $codes[0]])->assertStatus(422);
        $this->assertNotEquals($secret, $u->fresh()->getRawOriginal('two_factor_secret'), 'secret must be encrypted at rest');
    }

    public function test_totp_matches_rfc6238_vector(): void
    {
        $tf = new TwoFactorService;
        // RFC 6238 SHA-1 test secret "12345678901234567890" at T=59 -> 94287082 (8 digits) => last 6: 287082
        $secret = $tf->base32Encode('12345678901234567890');
        $this->assertSame('287082', $tf->code($secret, 59));
        $this->assertSame('081804', $tf->code($secret, 1111111109));
    }

    public function test_forgot_password_does_not_enumerate(): void
    {
        $this->postJson('/api/v1/auth/forgot-password', ['email' => 'nobody@example.com'])->assertOk();
    }
}
