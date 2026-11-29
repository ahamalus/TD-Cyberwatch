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

    /** Tax rate (percent) applied for a currency; configured via TAX_RATES. */
    public function taxRate(string $currency): float
    {
        return (float) (config('metastudio.billing.tax_rates')[strtoupper($currency)] ?? 0);
    }

    /**
     * Price a plan change. Upgrades are charged now, minus a prorated credit for the unused part of the current paid
     * period (same currency only); downgrades are scheduled for the end of the period at no charge.
     */
    public function quote(User $user, Plan $plan, string $interval, string $currency): array
    {
        $currency = strtoupper($currency);
        if ($plan->slug === 'enterprise') {
            throw new ApiException('Enterprise plans are arranged with our sales team.', 'contact_sales', 422);
        }
        $current = $this->plans->subscriptionFor($user);
        $currentPlan = $current?->plan;
        if ($currentPlan && $currentPlan->id === $plan->id && $current->interval === $interval && ! $current->cancel_at_period_end) {
            throw new ApiException("You are already on the {$plan->name} plan.", 'conflict', 409);
        }
        $paidCurrent = $currentPlan && $currentPlan->slug !== 'free' && $current->current_period_end?->isFuture();
        $downgrade = $paidCurrent && ($plan->tier < $currentPlan->tier || ($plan->tier === $currentPlan->tier && $interval === 'monthly' && $current->interval === 'yearly'));
        if ($downgrade) {
            return ['type' => 'downgrade', 'plan' => $plan->slug, 'interval' => $interval, 'currency' => $currency, 'price_minor' => 0,
                'proration_credit_minor' => 0, 'tax_minor' => 0, 'total_minor' => 0, 'effective_at' => $current->current_period_end->toIso8601String()];
        }
        if ($plan->slug === 'free') {
            return ['type' => 'new', 'plan' => 'free', 'interval' => $interval, 'currency' => $currency, 'price_minor' => 0,
                'proration_credit_minor' => 0, 'tax_minor' => 0, 'total_minor' => 0, 'effective_at' => now()->toIso8601String()];
        }
        $price = $plan->priceFor($currency, $interval) ?? throw new ApiException("{$plan->name} is not available in {$currency}.", 'validation_failed', 422);
        $credit = 0;
        if ($paidCurrent) {
            $last = Payment::where('subscription_id', $current->id)->where('status', 'succeeded')->latest('id')->first();
            if ($last && $last->currency === $currency) {
                $paid = (int) ($last->gateway_payload['subtotal_minor'] ?? $last->amount_minor);
                $period = max(1, $current->current_period_start->diffInSeconds($current->current_period_end));
                $remaining = max(0, now()->diffInSeconds($current->current_period_end, false));
                $credit = (int) min($price, floor($paid * $remaining / $period));
            }
        }
        $net = $price - $credit;
        $tax = (int) round($net * $this->taxRate($currency) / 100);

        return ['type' => $paidCurrent ? 'upgrade' : 'new', 'plan' => $plan->slug, 'interval' => $interval, 'currency' => $currency,
            'price_minor' => $price, 'proration_credit_minor' => $credit, 'tax_minor' => $tax, 'tax_rate' => $this->taxRate($currency),
            'total_minor' => $net + $tax, 'effective_at' => now()->toIso8601String()];
    }

    public function startSubscription(User $user, Plan $plan, string $interval, string $gatewayName, string $currency): array
    {
        $q = $this->quote($user, $plan, $interval, $currency);
        if ($q['type'] === 'downgrade') {
            $sub = $this->plans->subscriptionFor($user);
            $sub->update(['scheduled_plan_id' => $plan->id, 'scheduled_interval' => $interval]);
            AuditLogger::log('billing.downgrade_scheduled', $sub, ['plan' => $plan->slug, 'effective_at' => $q['effective_at']], $user);

            return ['scheduled' => true, 'effective_at' => $q['effective_at'], 'quote' => $q];
        }
        if ($q['total_minor'] === 0) {
            $this->activate($user, $plan, $interval, null, null, null);

            return ['activated' => true, 'quote' => $q];
        }
        if ($gatewayName === '') {
            throw new ApiException('Choose a payment method to continue.', 'validation_failed', 422, ['errors' => ['gateway' => ['Required for paid plans.']]]);
        }
        $gw = $this->gateway($gatewayName);
        if (! $gw->supportsCurrency($q['currency'])) {
            throw new ApiException(ucfirst($gatewayName)." does not support {$q['currency']}.", 'validation_failed', 422);
        }
        $payment = Payment::create(['user_id' => $user->id, 'gateway' => $gatewayName, 'reference' => $this->reference(),
            'amount_minor' => $q['total_minor'], 'currency' => $q['currency'], 'status' => 'pending', 'purpose' => 'subscription',
            'gateway_payload' => ['plan' => $plan->slug, 'interval' => $interval, 'subtotal_minor' => $q['price_minor'] - $q['proration_credit_minor'],
                'price_minor' => $q['price_minor'], 'proration_credit_minor' => $q['proration_credit_minor'], 'tax_minor' => $q['tax_minor']]]);
        // Gateway-managed recurring plans cannot carry a one-off proration amount; charge the prorated amount once.
        $url = $gw->checkout($payment, $user, $q['proration_credit_minor'] > 0 ? null : $plan, $interval, $this->callbackUrl($payment));
        AuditLogger::log('billing.checkout_started', $payment, ['plan' => $plan->slug, 'gateway' => $gatewayName, 'type' => $q['type']]);

        return ['redirect_url' => $url, 'quote' => $q];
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
                            $pl = $payment->gateway_payload;
                            $lines = [['description' => "MetaStudio {$plan->name} — {$sub->interval}", 'amount_minor' => (int) ($pl['price_minor'] ?? $payment->amount_minor)]];
                            if (! empty($pl['proration_credit_minor'])) {
                                $lines[] = ['description' => 'Credit for unused time on previous plan', 'amount_minor' => -(int) $pl['proration_credit_minor']];
                            }
                            $this->invoice($user, $payment, $sub, $lines, (int) ($pl['tax_minor'] ?? 0));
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
                    if ($payment && ! $sub) {
                        $payment->user?->notify(new \App\Notifications\BillingAlert('checkout_failed', $payment->gateway_payload['plan'] ?? 'your plan'));
                    }
                    if ($sub) {
                        $sub->increment('failed_payment_count');
                        $sub->update(['status' => $sub->failed_payment_count >= 3 ? 'expired' : 'past_due']);
                        AuditLogger::log('billing.payment_failed', $sub, ['count' => $sub->failed_payment_count], $sub->user);
                        $sub->user?->notify(new \App\Notifications\BillingAlert($sub->status === 'expired' ? 'expired' : 'payment_failed', $sub->plan->name));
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
            ->whereIn('status', ['active', 'trialing', 'past_due'])->update(['status' => 'cancelled', 'cancelled_at' => now(), 'scheduled_plan_id' => null]);
        $sub = Subscription::create(['user_id' => $user->id, 'organisation_id' => $user->current_organisation_id, 'plan_id' => $plan->id,
            'status' => 'active', 'interval' => $interval, 'currency' => $plan->currency, 'gateway' => $gateway,
            'gateway_subscription_id' => $gatewaySubId, 'gateway_customer_id' => $customerId, 'current_period_start' => now(),
            'current_period_end' => $plan->slug === 'free' ? null : ($periodEnd ? \Illuminate\Support\Carbon::createFromTimestamp($periodEnd) : ($interval === 'yearly' ? now()->addYear() : now()->addMonth()))]);
        $this->credits->apply($user, (int) $plan->limit('monthly_credits', 0), 'monthly_grant', ['note' => "plan:{$plan->slug}"]);
        AuditLogger::log('billing.subscription_activated', $sub, ['plan' => $plan->slug], $user);

        return $sub;
    }

    public function invoice(User $user, Payment $payment, ?Subscription $sub, array $lines, int $tax = 0): Invoice
    {
        $count = Invoice::whereYear('issued_at', now()->year)->count() + 1;

        return Invoice::create(['number' => config('metastudio.billing.invoice_prefix').'-'.now()->format('Y').'-'.str_pad((string) $count, 6, '0', STR_PAD_LEFT),
            'user_id' => $user->id, 'organisation_id' => $user->current_organisation_id, 'subscription_id' => $sub?->id, 'payment_id' => $payment->id,
            'subtotal_minor' => $payment->amount_minor - $tax, 'tax_minor' => $tax, 'total_minor' => $payment->amount_minor, 'currency' => $payment->currency,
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
