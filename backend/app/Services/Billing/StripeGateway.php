<?php

namespace App\Services\Billing;

use App\Exceptions\ApiException;
use App\Models\Payment;
use App\Models\Plan;
use App\Models\User;
use Illuminate\Http\Request;
use Illuminate\Support\Facades\Http;

/** Stripe Checkout (USD, EUR, GBP). Docs: https://docs.stripe.com/api */
class StripeGateway implements PaymentGateway
{
    public function name(): string
    {
        return 'stripe';
    }

    private function cfg(string $k): mixed
    {
        return config("metastudio.billing.gateways.stripe.$k");
    }

    public function isConfigured(): bool
    {
        return (bool) $this->cfg('secret') && (bool) $this->cfg('webhook_secret');
    }

    public function supportsCurrency(string $currency): bool
    {
        return in_array(strtoupper($currency), $this->cfg('currencies'), true);
    }

    public function checkout(Payment $payment, User $user, ?Plan $plan, string $interval, string $callbackUrl): string
    {
        $price = $plan?->gateway_plan_codes['stripe'][$interval] ?? null;
        $form = ['success_url' => $callbackUrl.'&status=success', 'cancel_url' => $callbackUrl.'&status=cancelled',
            'client_reference_id' => $payment->reference, 'customer_email' => $user->email,
            'metadata[payment_uuid]' => $payment->uuid, 'metadata[reference]' => $payment->reference];
        if ($price) {
            $form += ['mode' => 'subscription', 'line_items[0][price]' => $price, 'line_items[0][quantity]' => 1,
                'subscription_data[metadata][reference]' => $payment->reference];
        } else {
            $form += ['mode' => 'payment', 'line_items[0][quantity]' => 1,
                'line_items[0][price_data][currency]' => strtolower($payment->currency),
                'line_items[0][price_data][unit_amount]' => $payment->amount_minor,
                'line_items[0][price_data][product_data][name]' => $plan ? "MetaStudio {$plan->name} ({$interval})" : 'MetaStudio processing credits'];
        }
        $r = Http::withToken($this->cfg('secret'))->asForm()->timeout(20)->post($this->cfg('base_url').'/v1/checkout/sessions', $form);
        if (! $r->successful()) {
            throw new ApiException('The payment provider could not start checkout: '.($r->json('error.message') ?? 'unknown error'), 'payment_error', 502);
        }

        return $r->json('url');
    }

    public function parseWebhook(Request $request): ?array
    {
        if (! $this->isConfigured() || ! $this->validSignature($request->getContent(), (string) $request->header('Stripe-Signature'))) {
            return null;
        }
        $e = $request->json()->all();
        $o = $e['data']['object'] ?? [];
        [$type, $ref] = match ($e['type'] ?? '') {
            'checkout.session.completed' => [($o['payment_status'] ?? '') === 'paid' ? 'payment_succeeded' : 'ignored', $o['client_reference_id'] ?? null],
            'invoice.paid' => ['payment_succeeded', $o['subscription_details']['metadata']['reference'] ?? null],
            'invoice.payment_failed' => ['payment_failed', $o['subscription_details']['metadata']['reference'] ?? null],
            'customer.subscription.deleted' => ['subscription_cancelled', $o['metadata']['reference'] ?? null],
            default => ['ignored', null],
        };
        $sub = $o['subscription'] ?? (($e['type'] ?? '') === 'customer.subscription.deleted' ? ($o['id'] ?? null) : null);
        $periodEnd = $o['lines']['data'][0]['period']['end'] ?? ($o['current_period_end'] ?? null);

        return ['type' => $type, 'reference' => $ref, 'subscription_id' => $sub, 'customer_id' => $o['customer'] ?? null,
            'amount_minor' => $o['amount_total'] ?? $o['amount_paid'] ?? null, 'currency' => isset($o['currency']) ? strtoupper($o['currency']) : null,
            'period_end' => $periodEnd, 'raw' => $e];
    }

    /** Stripe-Signature: t=timestamp,v1=hex(hmac_sha256(secret, "t.payload")); 5-minute tolerance. */
    public function validSignature(string $payload, string $header): bool
    {
        $parts = [];
        foreach (explode(',', $header) as $kv) {
            [$k, $v] = array_pad(explode('=', trim($kv), 2), 2, null);
            $parts[$k][] = $v;
        }
        $t = (int) ($parts['t'][0] ?? 0);
        if (! $t || abs(time() - $t) > 300) {
            return false;
        }
        $expected = hash_hmac('sha256', $t.'.'.$payload, (string) $this->cfg('webhook_secret'));
        foreach ($parts['v1'] ?? [] as $sig) {
            if (hash_equals($expected, (string) $sig)) {
                return true;
            }
        }

        return false;
    }
}
