<?php

namespace Tests\Feature;

use App\Models\Invoice;
use App\Models\Payment;
use App\Models\Plan;
use App\Models\Subscription;
use App\Notifications\BillingAlert;
use App\Services\PlanService;
use Illuminate\Foundation\Testing\RefreshDatabase;
use Illuminate\Support\Facades\Http;
use Illuminate\Support\Facades\Notification;
use Tests\TestCase;

class BillingChangeTest extends TestCase
{
    use RefreshDatabase;

    protected function setUp(): void
    {
        parent::setUp();
        $this->seedPlans();
        config(['metastudio.billing.gateways.paystack.secret' => 'sk_test_x']);
        Http::fake(['api.paystack.co/transaction/initialize' => Http::response(['status' => true, 'data' => ['authorization_url' => 'https://checkout.paystack.com/x']])]);
    }

    /** Buy a plan through the real checkout + signed webhook path. */
    private function buy($user, string $plan, string $currency = 'NGN'): Payment
    {
        $this->signIn($user)->postJson('/api/v1/billing/checkout', ['plan' => $plan, 'interval' => 'monthly', 'gateway' => 'paystack', 'currency' => $currency])->assertOk();
        $p = Payment::where('user_id', $user->id)->latest('id')->first();
        $body = json_encode(['event' => 'charge.success', 'data' => ['reference' => $p->reference, 'amount' => $p->amount_minor, 'currency' => $currency]]);
        $this->call('POST', '/api/v1/billing/webhooks/paystack', [], [], [], ['CONTENT_TYPE' => 'application/json',
            'HTTP_X_PAYSTACK_SIGNATURE' => hash_hmac('sha512', $body, 'sk_test_x')], $body)->assertOk();

        return $p->fresh();
    }

    public function test_quote_applies_configured_tax(): void
    {
        config(['metastudio.billing.tax_rates' => ['NGN' => 7.5]]);
        $u = $this->makeUser();
        $q = $this->signIn($u)->getJson('/api/v1/billing/quote?plan=professional&interval=monthly&currency=NGN')->assertOk()->json('data');
        $this->assertSame('new', $q['type']);
        $this->assertSame(2400000, $q['price_minor']);
        $this->assertSame(180000, $q['tax_minor']);
        $this->assertSame(2580000, $q['total_minor']);
        $p = $this->buy($u, 'professional');
        $this->assertSame(2580000, $p->amount_minor);
        $inv = Invoice::where('payment_id', $p->id)->first();
        $this->assertSame(180000, $inv->tax_minor);
        $this->assertSame(2400000, $inv->subtotal_minor);
    }

    public function test_upgrade_is_prorated_and_invoiced_with_credit_line(): void
    {
        $u = $this->makeUser();
        $this->buy($u, 'starter');                                    // ₦9,500
        $this->travelTo(now()->addDays(15));                          // about half the month used
        $q = $this->getJson('/api/v1/billing/quote?plan=professional&interval=monthly&currency=NGN')->json('data');
        $this->assertSame('upgrade', $q['type']);
        $this->assertEqualsWithDelta(950000 / 2, $q['proration_credit_minor'], 950000 * 0.05);
        $this->assertSame(2400000 - $q['proration_credit_minor'], $q['total_minor']);
        $p = $this->buy($u, 'professional');
        $this->assertSame($q['total_minor'], $p->amount_minor);
        $this->assertSame('professional', app(PlanService::class)->planFor($u->fresh())->slug);
        $lines = Invoice::where('payment_id', $p->id)->first()->lines;
        $this->assertCount(2, $lines);
        $this->assertLessThan(0, $lines[1]['amount_minor']);
    }

    public function test_cross_currency_upgrade_gets_no_credit(): void
    {
        config(['metastudio.billing.gateways.stripe.secret' => 'sk', 'metastudio.billing.gateways.stripe.webhook_secret' => 'wh']);
        $u = $this->makeUser();
        $this->buy($u, 'starter', 'NGN');
        $q = $this->getJson('/api/v1/billing/quote?plan=professional&interval=monthly&currency=USD')->json('data');
        $this->assertSame(0, $q['proration_credit_minor']);
        $this->assertSame(2400, $q['total_minor']);
    }

    public function test_downgrade_is_scheduled_and_applied_at_period_end(): void
    {
        Notification::fake();
        $u = $this->makeUser();
        $this->buy($u, 'business');
        $r = $this->postJson('/api/v1/billing/checkout', ['plan' => 'free', 'interval' => 'monthly'])->assertOk()->assertJsonPath('scheduled', true);
        $this->assertNotNull($r->json('effective_at'));
        $this->assertSame('business', app(PlanService::class)->planFor($u->fresh())->slug, 'still on business until period end');
        $this->getJson('/api/v1/billing')->assertJsonPath('subscription.scheduled_plan', 'free');
        $this->postJson('/api/v1/billing/checkout', ['plan' => 'business', 'interval' => 'monthly', 'gateway' => 'paystack', 'currency' => 'NGN'])->assertStatus(409);

        $this->travelTo(now()->addMonth()->addDay());
        $this->artisan('metastudio:expire-subscriptions')->assertSuccessful();
        $this->assertSame('free', app(PlanService::class)->planFor($u->fresh())->slug);
        Notification::assertSentTo($u, BillingAlert::class, fn ($n) => $n->kind === 'downgraded');
    }

    public function test_paid_downgrade_requires_new_checkout_after_period(): void
    {
        Notification::fake();
        $u = $this->makeUser();
        $this->buy($u, 'business');
        $this->postJson('/api/v1/billing/checkout', ['plan' => 'starter', 'interval' => 'monthly', 'gateway' => 'paystack', 'currency' => 'NGN'])->assertJsonPath('scheduled', true);
        $this->travelTo(now()->addMonth()->addDay());
        $this->artisan('metastudio:expire-subscriptions')->assertSuccessful();
        $this->assertSame('free', app(PlanService::class)->planFor($u->fresh())->slug);
        Notification::assertSentTo($u, BillingAlert::class, fn ($n) => $n->kind === 'downgrade_needs_checkout');
    }

    public function test_failed_renewal_sends_dunning_notice(): void
    {
        Notification::fake();
        $u = $this->makeUser();
        $sub = app(\App\Services\Billing\BillingService::class)->activate($u, Plan::where('slug', 'starter')->first(), 'monthly', 'paystack', 'SUB_9', 'CUS_9');
        $body = json_encode(['event' => 'invoice.payment_failed', 'data' => ['subscription' => ['subscription_code' => 'SUB_9']]]);
        $this->call('POST', '/api/v1/billing/webhooks/paystack', [], [], [], ['CONTENT_TYPE' => 'application/json',
            'HTTP_X_PAYSTACK_SIGNATURE' => hash_hmac('sha512', $body, 'sk_test_x')], $body)->assertOk();
        Notification::assertSentTo($u, BillingAlert::class, fn ($n) => $n->kind === 'payment_failed' && in_array('mail', $n->via($u), true));
        $this->assertSame('past_due', Subscription::find($sub->id)->status);
    }

    public function test_downgrade_needs_no_gateway_but_paid_change_does(): void
    {
        $u = $this->makeUser();
        $this->buy($u, 'business');
        $this->postJson('/api/v1/billing/checkout', ['plan' => 'starter', 'interval' => 'monthly', 'currency' => 'NGN'])->assertOk()->assertJsonPath('scheduled', true);
        $other = $this->makeUser();
        $this->signIn($other)->postJson('/api/v1/billing/checkout', ['plan' => 'starter', 'interval' => 'monthly', 'currency' => 'NGN'])
            ->assertStatus(422)->assertJsonPath('message', 'Choose a payment method to continue.');
    }
}
