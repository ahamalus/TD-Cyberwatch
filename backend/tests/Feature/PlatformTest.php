<?php

namespace Tests\Feature;

use App\Models\ApiKey;
use App\Models\Payment;
use App\Models\Plan;
use App\Models\Subscription;
use App\Models\User;
use App\Services\Billing\BillingService;
use App\Services\CreditService;
use App\Support\SafeUrl;
use Illuminate\Foundation\Testing\RefreshDatabase;
use Illuminate\Support\Facades\Http;
use Illuminate\Support\Facades\Queue;
use Tests\TestCase;

class PlatformTest extends TestCase
{
    use RefreshDatabase;

    protected function setUp(): void
    {
        parent::setUp();
        $this->seedPlans();
    }

    public function test_public_api_key_lifecycle_auth_and_sandbox(): void
    {
        Queue::fake();
        $u = $this->makeUser('starter', 100);
        $secret = $this->actingAs($u)->postJson('/api/v1/api-keys', ['name' => 'CI', 'sandbox' => true])->assertCreated()->json('secret');
        $this->assertStringStartsWith('tdms_test_', $secret);
        $this->assertSame(hash('sha256', $secret), ApiKey::first()->key_hash);
        $this->assertStringNotContainsString($secret, json_encode($this->getJson('/api/v1/api-keys')->json()));
        $this->app['auth']->forgetGuards();

        $this->getJson('/api/public/v1/usage')->assertStatus(401);
        $this->getJson('/api/public/v1/usage', ['Authorization' => 'Bearer tdms_live_wrong'])->assertStatus(401);
        $h = ['Authorization' => "Bearer $secret", 'Accept' => 'application/json'];
        $this->getJson('/api/public/v1/tools', $h)->assertOk()->assertHeader('X-RateLimit-Limit', '30');
        $file = $this->post('/api/public/v1/files', ['file' => $this->pdfUpload()], $h)->assertCreated()->json('data.uuid');
        $job = $this->postJson('/api/public/v1/jobs', ['tool' => 'compress-pdf', 'files' => [$file]], $h)->assertStatus(202)->json('data.uuid');
        $this->getJson("/api/public/v1/jobs/$job", $h)->assertOk()->assertJsonPath('data.status', 'queued');
        $this->assertDatabaseHas('api_requests', ['api_key_id' => ApiKey::first()->id, 'status' => 202]);

        // sandbox upload limit: 2 MB
        $big = \Illuminate\Http\UploadedFile::fake()->create('big.pdf', 3000, 'application/pdf');
        $this->post('/api/public/v1/files', ['file' => $big], $h)->assertStatus(413);

        // another user's file is invisible through the API
        $other = $this->makeUser();
        $theirs = $this->signIn($other)->post('/api/v1/files', ['file' => $this->pdfUpload()], ['Accept' => 'application/json'])->json('data.uuid');
        $this->flushSession();
        $this->app['auth']->forgetGuards();
        $this->getJson("/api/public/v1/files/$theirs", $h)->assertNotFound();

        ApiKey::first()->update(['revoked_at' => now()]);
        $this->getJson('/api/public/v1/usage', $h)->assertStatus(401);
    }

    public function test_public_api_rate_limit(): void
    {
        $u = $this->makeUser();  // free: 10 req/min
        $secret = $this->actingAs($u)->postJson('/api/v1/api-keys', ['name' => 'x'])->json('secret');
        $this->app['auth']->forgetGuards();
        for ($i = 0; $i < 10; $i++) {
            $this->getJson('/api/public/v1/usage', ['Authorization' => "Bearer $secret"])->assertOk();
        }
        $this->getJson('/api/public/v1/usage', ['Authorization' => "Bearer $secret"])->assertStatus(429)->assertJsonPath('code', 'rate_limited');
    }

    public function test_openapi_document_is_valid_shape(): void
    {
        $doc = $this->getJson('/api/public/v1/openapi.json')->assertOk()->json();
        $this->assertSame('3.1.0', $doc['openapi']);
        $this->assertArrayHasKey('/jobs', $doc['paths']);
        $this->assertContains('compress-pdf', $doc['paths']['/jobs']['post']['requestBody']['content']['application/json']['schema']['properties']['tool']['enum']);
    }

    public function test_paystack_webhook_signature_and_subscription_activation(): void
    {
        config(['metastudio.billing.gateways.paystack.secret' => 'sk_test_x']);
        $u = $this->makeUser();
        Http::fake(['api.paystack.co/transaction/initialize' => Http::response(['status' => true, 'data' => ['authorization_url' => 'https://checkout.paystack.com/abc']])]);
        $this->actingAs($u)->postJson('/api/v1/billing/checkout', ['plan' => 'professional', 'interval' => 'monthly', 'gateway' => 'paystack', 'currency' => 'NGN'])
            ->assertOk()->assertJsonPath('redirect_url', 'https://checkout.paystack.com/abc');
        $payment = Payment::first();
        $this->assertSame(2400000, $payment->amount_minor);
        Http::assertSent(fn ($r) => $r['amount'] === 2400000 && $r['currency'] === 'NGN' && $r['email'] === $u->email);

        $body = json_encode(['event' => 'charge.success', 'data' => ['reference' => $payment->reference, 'amount' => 2400000, 'currency' => 'NGN']]);
        $this->call('POST', '/api/v1/billing/webhooks/paystack', [], [], [], ['CONTENT_TYPE' => 'application/json', 'HTTP_X_PAYSTACK_SIGNATURE' => 'bad'], $body)->assertStatus(400);
        $this->assertSame('pending', $payment->fresh()->status);
        $sig = hash_hmac('sha512', $body, 'sk_test_x');
        $this->call('POST', '/api/v1/billing/webhooks/paystack', [], [], [], ['CONTENT_TYPE' => 'application/json', 'HTTP_X_PAYSTACK_SIGNATURE' => $sig], $body)->assertOk();
        $this->call('POST', '/api/v1/billing/webhooks/paystack', [], [], [], ['CONTENT_TYPE' => 'application/json', 'HTTP_X_PAYSTACK_SIGNATURE' => $sig], $body)->assertOk(); // idempotent
        $this->assertSame('succeeded', $payment->fresh()->status);
        $this->getJson('/api/v1/auth/me')->assertJsonPath('user.plan.slug', 'professional');
        $this->assertSame(1, Subscription::where('user_id', $u->id)->where('status', 'active')->count());
        $this->assertDatabaseCount('invoices', 1);
        $inv = $this->getJson('/api/v1/billing')->json('invoices.0.uuid');
        $this->get("/api/v1/billing/invoices/$inv")->assertOk()->assertSee('NGN 24,000.00');
    }

    public function test_payment_amount_mismatch_is_rejected(): void
    {
        config(['metastudio.billing.gateways.paystack.secret' => 'sk_test_x']);
        $u = $this->makeUser();
        $p = Payment::create(['user_id' => $u->id, 'gateway' => 'paystack', 'reference' => 'REF1', 'amount_minor' => 2400000, 'currency' => 'NGN',
            'status' => 'pending', 'purpose' => 'subscription', 'gateway_payload' => ['plan' => 'professional', 'interval' => 'monthly']]);
        $body = json_encode(['event' => 'charge.success', 'data' => ['reference' => 'REF1', 'amount' => 100, 'currency' => 'NGN']]);
        $this->call('POST', '/api/v1/billing/webhooks/paystack', [], [], [], ['CONTENT_TYPE' => 'application/json',
            'HTTP_X_PAYSTACK_SIGNATURE' => hash_hmac('sha512', $body, 'sk_test_x')], $body)->assertOk();
        $this->assertSame('failed', $p->fresh()->status);
        $this->assertSame(0, Subscription::where('user_id', $u->id)->where('plan_id', Plan::where('slug', 'professional')->value('id'))->count());
    }

    public function test_stripe_signature_verification(): void
    {
        config(['metastudio.billing.gateways.stripe.secret' => 'sk', 'metastudio.billing.gateways.stripe.webhook_secret' => 'whsec_x']);
        $g = app(\App\Services\Billing\StripeGateway::class);
        $payload = '{"type":"x"}';
        $t = time();
        $this->assertTrue($g->validSignature($payload, "t=$t,v1=".hash_hmac('sha256', "$t.$payload", 'whsec_x')));
        $this->assertFalse($g->validSignature($payload, "t=$t,v1=deadbeef"));
        $old = $t - 600;
        $this->assertFalse($g->validSignature($payload, "t=$old,v1=".hash_hmac('sha256', "$old.$payload", 'whsec_x')));
    }

    public function test_unconfigured_gateway_is_reported_not_faked(): void
    {
        $u = $this->makeUser();
        $this->actingAs($u)->postJson('/api/v1/billing/checkout', ['plan' => 'starter', 'interval' => 'monthly', 'gateway' => 'stripe', 'currency' => 'USD'])
            ->assertStatus(503)->assertJsonPath('code', 'gateway_unavailable');
    }

    public function test_failed_payments_mark_past_due_then_expired(): void
    {
        config(['metastudio.billing.gateways.paystack.secret' => 'sk_test_x']);
        $u = $this->makeUser();
        $sub = app(BillingService::class)->activate($u, Plan::where('slug', 'starter')->first(), 'monthly', 'paystack', 'SUB_1', 'CUS_1');
        $body = json_encode(['event' => 'invoice.payment_failed', 'data' => ['subscription' => ['subscription_code' => 'SUB_1']]]);
        $send = fn () => $this->call('POST', '/api/v1/billing/webhooks/paystack', [], [], [], ['CONTENT_TYPE' => 'application/json',
            'HTTP_X_PAYSTACK_SIGNATURE' => hash_hmac('sha512', $body, 'sk_test_x')], $body)->assertOk();
        $send();
        $this->assertSame('past_due', $sub->fresh()->status);
        $send();
        $send();
        $this->assertSame('expired', $sub->fresh()->status);
    }

    public function test_admin_area_requires_role_and_works(): void
    {
        $user = $this->makeUser();
        $this->actingAs($user)->getJson('/api/v1/admin/stats')->assertStatus(403);
        $admin = User::factory()->create();
        $admin->forceFill(['role' => 'admin'])->save();
        $this->actingAs($admin)->getJson('/api/v1/admin/stats')->assertOk()->assertJsonStructure(['totals' => ['users', 'jobs_today'], 'series', 'top_tools', 'performance']);
        $this->patchJson('/api/v1/admin/tools/compress-pdf', ['enabled' => false])->assertOk();
        $this->getJson('/api/v1/tools/compress-pdf')->assertJsonPath('data.enabled', false);
        $this->patchJson("/api/v1/admin/users/{$user->id}", ['credits_adjustment' => 250, 'plan' => 'business'])->assertOk();
        $this->assertSame('business', app(\App\Services\PlanService::class)->planFor($user->fresh())->slug);
        $this->patchJson("/api/v1/admin/users/{$user->id}", ['role' => 'super_admin'])->assertStatus(403);
        $this->postJson('/api/v1/admin/ai-providers', ['name' => 'Claude', 'driver' => 'anthropic', 'model' => 'claude-opus-5-5', 'api_key' => 'sk-ant-secret', 'is_default' => true, 'active' => true])->assertCreated();
        $list = $this->getJson('/api/v1/admin/ai-providers')->assertOk();
        $this->assertStringNotContainsString('sk-ant-secret', $list->getContent());
        $this->assertTrue($list->json('data.0.has_api_key'));
        $this->getJson('/api/v1/admin/audit-logs')->assertOk();
        $this->assertDatabaseHas('audit_logs', ['action' => 'admin.tool_updated']);
    }

    public function test_organisation_requires_business_and_supports_invites(): void
    {
        \Illuminate\Support\Facades\Notification::fake();
        $u = $this->makeUser('starter');
        $this->actingAs($u)->postJson('/api/v1/organisations', ['name' => 'Acme'])->assertStatus(403)->assertJsonPath('code', 'plan_required');
        $owner = $this->makeUser('business');
        $org = $this->actingAs($owner)->postJson('/api/v1/organisations', ['name' => 'Acme'])->assertCreated()->json('data.uuid');
        $this->postJson("/api/v1/organisations/$org/invitations", ['email' => 'member@example.com', 'role' => 'member'])->assertCreated();
        $token = null;
        \Illuminate\Support\Facades\Notification::assertSentOnDemand(\App\Notifications\OrganisationInvite::class, function ($n) use (&$token) {
            $token = $n->token;

            return true;
        });
        $member = $this->makeUser('free', 100, ['email' => 'member@example.com']);
        $stranger = $this->makeUser();
        $this->actingAs($stranger)->postJson("/api/v1/invitations/$token/accept")->assertStatus(403);
        $this->actingAs($member)->postJson("/api/v1/invitations/$token/accept")->assertOk();
        $this->actingAs($member)->postJson("/api/v1/organisations/$org/invitations", ['email' => 'x@example.com', 'role' => 'member'])->assertStatus(403);
        $this->actingAs($stranger)->getJson("/api/v1/organisations/$org")->assertNotFound();
        $this->actingAs($owner)->getJson("/api/v1/organisations/$org")->assertJsonCount(2, 'data.members');
    }

    public function test_webhook_ssrf_protection(): void
    {
        $this->assertFalse(SafeUrl::isPublicHttps('https://127.0.0.1/hook'));
        $this->assertFalse(SafeUrl::isPublicHttps('https://169.254.169.254/latest/meta-data'));
        $this->assertFalse(SafeUrl::isPublicHttps('https://10.0.0.5/x'));
        $this->assertFalse(SafeUrl::isPublicHttps('http://8.8.8.8/x'));
        $this->assertFalse(SafeUrl::isPublicHttps('https://user:pass@8.8.8.8/x'));
        $this->assertTrue(SafeUrl::isPublicHttps('https://8.8.8.8/x'));
        $u = $this->makeUser();
        $this->actingAs($u)->postJson('/api/v1/webhooks', ['url' => 'https://127.0.0.1/hook', 'events' => ['job.completed']])->assertStatus(422);
    }

    public function test_account_export_and_deletion_flow(): void
    {
        $u = $this->makeUser();
        $this->actingAs($u)->post('/api/v1/files', ['file' => $this->pdfUpload()], ['Accept' => 'application/json'])->assertCreated();
        $url = $this->postJson('/api/v1/account/export')->assertOk()->json('url');
        $this->get($url)->assertOk();
        $this->deleteJson('/api/v1/account', ['password' => 'password', 'confirm' => 'DELETE'])->assertOk();
        $this->assertSame('pending_deletion', $u->fresh()->status);
        $this->travel(15)->days();
        $this->artisan('metastudio:process-account-deletions')->assertSuccessful();
        $this->assertSoftDeleted('users', ['id' => $u->id]);
        $this->assertSame(0, \App\Models\StoredFile::where('user_id', $u->id)->count());
    }

    public function test_credits_ledger_is_consistent(): void
    {
        $u = $this->makeUser('free', 0);
        $c = app(CreditService::class);
        $c->apply($u, 100, 'purchase');
        $c->apply($u, -30, 'job');
        $this->assertSame(70, $c->balance($u));
    }
}
