<?php

namespace App\Services\Billing;

use App\Exceptions\ApiException;
use App\Models\Invoice;
use App\Models\Payment;
use App\Models\Plan;
use App\Models\Subscription;
use App\Models\User;
use App\Services\AuditLogger;
use App\Services\CreditService;
use App\Services\PlanService;
use Illuminate\Support\Facades\DB;
use Illuminate\Support\Str;

class BillingService
{
    public function __construct(private PlanService $plans, private CreditService $credits) {}

    public function gateway(string $name): PaymentGateway
    {
        $gw = match ($name) {
            'paystack' => app(PaystackGateway::class),
            'stripe' => app(StripeGateway::class),
            default => throw new ApiException('Unknown payment gateway.', 'validation_failed', 422),
        };
        if (! $gw->isConfigured()) {
            throw new ApiException(ucfirst($name).' payments are not configured on this deployment.', 'gateway_unavailable', 503);
        }

        return $gw;
    }

    public function availableGateways(): array
    {
        return collect(['paystack', 'stripe'])->filter(fn ($g) => app($g === 'paystack' ? PaystackGateway::class : StripeGateway::class)->isConfigured())->values()->all();
    }

    public function startSubscription(User $user, Plan $plan, string $interval, string $gatewayName, string $currency): array
    {
        if ($plan->slug === 'free') {
            $this->activate($user, $plan, $interval, null, null, null);

            return ['activated' => true];
        }
        if ($plan->slug === 'enterprise') {
            throw new ApiException('Enterprise plans are arranged with our sales team.', 'contact_sales', 422);
        }
        $amount = $plan->priceFor($currency, $interval) ?? throw new ApiException("{$plan->name} is not available in {$currency}.", 'validation_failed', 422);
        $gw = $this->gateway($gatewayName);
        if (! $gw->supportsCurrency($currency)) {
            throw new ApiException(ucfirst($gatewayName)." does not support {$currency}.", 'validation_failed', 422);
        }
        $payment = Payment::create(['user_id' => $user->id, 'gateway' => $gatewayName, 'reference' => $this->reference(),
            'amount_minor' => $amount, 'currency' => strtoupper($currency), 'status' => 'pending', 'purpose' => 'subscription',
            'gateway_payload' => ['plan' => $plan->slug, 'interval' => $interval]]);
        $url = $gw->checkout($payment, $user, $plan, $interval, $this->callbackUrl($payment));
        AuditLogger::log('billing.checkout_started', $payment, ['plan' => $plan->slug, 'gateway' => $gatewayName]);

        return ['redirect_url' => $url];
    }

    public function buyCredits(User $user, string $pack, string $gatewayName, string $currency): array
    {
        $def = config("metastudio.billing.credit_packs.$pack") ?? throw new ApiException('Unknown credit pack.', 'validation_failed', 422);
        $amount = $def['prices'][strtoupper($currency)] ?? throw new ApiException("Credit packs are not sold in {$currency}.", 'validation_failed', 422);
        $gw = $this->gateway($gatewayName);
        $payment = Payment::create(['user_id' => $user->id, 'gateway' => $gatewayName, 'reference' => $this->reference(),
            'amount_minor' => $amount, 'currency' => strtoupper($currency), 'status' => 'pending', 'purpose' => 'credits',
            'gateway_payload' => ['credits' => $def['credits']]]);

        return ['redirect_url' => $gw->checkout($payment, $user, null, 'once', $this->callbackUrl($payment))];
    }

    /** Apply a verified, normalised gateway event. Idempotent. */
    public function handle(string $gatewayName, array $event): void
    {
        DB::transaction(function () use ($gatewayName, $event) {
            $payment = $event['reference'] ? Payment::where('reference', $event['reference'])->lockForUpdate()->first() : null;
            $sub = $event['subscription_id'] ? Subscription::where('gateway_subscription_id', $event['subscription_id'])->first() : null;

            switch ($event['type']) {
                case 'payment_succeeded':
                    if ($payment && $payment->status === 'pending') {
                        if ($event['amount_minor'] !== null && (int) $event['amount_minor'] < $payment->amount_minor) {
                            $payment->update(['status' => 'failed', 'failure_reason' => 'Amount mismatch']);
                            AuditLogger::log('billing.amount_mismatch', $payment, ['expected' => $payment->amount_minor, 'got' => $event['amount_minor']], $payment->user);

                            return;
                        }
                        $payment->update(['status' => 'succeeded', 'paid_at' => now(), 'gateway_payload' => array_merge($payment->gateway_payload ?? [], ['event' => $event['raw']['event'] ?? $event['raw']['type'] ?? null])]);
                        $user = $payment->user;
                        if ($payment->purpose === 'credits') {
                            $this->credits->apply($user, (int) $payment->gateway_payload['credits'], 'purchase', ['payment_id' => $payment->id]);
                            $this->invoice($user, $payment, null, [['description' => $payment->gateway_payload['credits'].' processing credits', 'amount_minor' => $payment->amount_minor]]);
                        } else {
                            $plan = Plan::where('slug', $payment->gateway_payload['plan'])->firstOrFail();
                            $sub = $this->activate($user, $plan, $payment->gateway_payload['interval'], $gatewayName, $event['subscription_id'], $event['customer_id'], $event['period_end']);
                            $payment->update(['subscription_id' => $sub->id]);
                            $this->invoice($user, $payment, $sub, [['description' => "MetaStudio {$plan->name} — {$sub->interval}", 'amount_minor' => $payment->amount_minor]]);
                        }
                    } elseif (! $payment && $sub) {
                        // renewal charge for an existing gateway-managed subscription
                        $renewal = Payment::firstOrCreate(['reference' => $event['raw']['data']['reference'] ?? $event['raw']['data']['object']['id'] ?? $this->reference()], [
                            'user_id' => $sub->user_id, 'subscription_id' => $sub->id, 'gateway' => $gatewayName,
                            'amount_minor' => (int) ($event['amount_minor'] ?? 0), 'currency' => $event['currency'] ?? $sub->currency,
                            'status' => 'succeeded', 'paid_at' => now(), 'purpose' => 'subscription']);
                        $sub->update(['status' => 'active', 'failed_payment_count' => 0, 'current_period_start' => now(),
                            'current_period_end' => $event['period_end'] ? \Illuminate\Support\Carbon::createFromTimestamp($event['period_end']) : ($sub->interval === 'yearly' ? now()->addYear() : now()->addMonth())]);
                        if ($renewal->wasRecentlyCreated) {
                            $this->invoice($sub->user, $renewal, $sub, [['description' => "MetaStudio {$sub->plan->name} renewal", 'amount_minor' => $renewal->amount_minor]]);
                            $this->credits->apply($sub->user, (int) $sub->plan->limit('monthly_credits', 0), 'monthly_grant', ['payment_id' => $renewal->id, 'note' => 'renewal']);
                        }
                    }
                    break;
                case 'payment_failed':
                    $payment?->update(['status' => 'failed', 'failure_reason' => 'Declined by the payment provider']);
                    if ($sub) {
                        $sub->increment('failed_payment_count');
                        $sub->update(['status' => $sub->failed_payment_count >= 3 ? 'expired' : 'past_due']);
                        AuditLogger::log('billing.payment_failed', $sub, ['count' => $sub->failed_payment_count], $sub->user);
                    }
                    break;
                case 'subscription_cancelled':
                    $sub?->update(['cancel_at_period_end' => true, 'cancelled_at' => now()]);
                    break;
            }
        });
    }

    public function activate(User $user, Plan $plan, string $interval, ?string $gateway, ?string $gatewaySubId, ?string $customerId, ?int $periodEnd = null): Subscription
    {
        Subscription::where('user_id', $user->id)->where('organisation_id', $user->current_organisation_id)
            ->whereIn('status', ['active', 'trialing', 'past_due'])->update(['status' => 'cancelled', 'cancelled_at' => now()]);
        $sub = Subscription::create(['user_id' => $user->id, 'organisation_id' => $user->current_organisation_id, 'plan_id' => $plan->id,
            'status' => 'active', 'interval' => $interval, 'currency' => $plan->currency, 'gateway' => $gateway,
            'gateway_subscription_id' => $gatewaySubId, 'gateway_customer_id' => $customerId, 'current_period_start' => now(),
            'current_period_end' => $plan->slug === 'free' ? null : ($periodEnd ? \Illuminate\Support\Carbon::createFromTimestamp($periodEnd) : ($interval === 'yearly' ? now()->addYear() : now()->addMonth()))]);
        $this->credits->apply($user, (int) $plan->limit('monthly_credits', 0), 'monthly_grant', ['note' => "plan:{$plan->slug}"]);
        AuditLogger::log('billing.subscription_activated', $sub, ['plan' => $plan->slug], $user);

        return $sub;
    }

    public function invoice(User $user, Payment $payment, ?Subscription $sub, array $lines): Invoice
    {
        $count = Invoice::whereYear('issued_at', now()->year)->count() + 1;

        return Invoice::create(['number' => config('metastudio.billing.invoice_prefix').'-'.now()->format('Y').'-'.str_pad((string) $count, 6, '0', STR_PAD_LEFT),
            'user_id' => $user->id, 'organisation_id' => $user->current_organisation_id, 'subscription_id' => $sub?->id, 'payment_id' => $payment->id,
            'subtotal_minor' => $payment->amount_minor, 'tax_minor' => 0, 'total_minor' => $payment->amount_minor, 'currency' => $payment->currency,
            'status' => 'paid', 'lines' => $lines, 'billing_details' => ['name' => $user->name, 'email' => $user->email],
            'issued_at' => now(), 'paid_at' => now()]);
    }

    private function reference(): string
    {
        return 'TDMS-'.now()->format('ymd').'-'.Str::upper(Str::random(12));
    }

    private function callbackUrl(Payment $payment): string
    {
        return rtrim(config('metastudio.frontend_url'), '/').'/billing?payment='.$payment->uuid;
    }
}
