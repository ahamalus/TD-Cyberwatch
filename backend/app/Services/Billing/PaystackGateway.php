<?php

namespace App\Services\Billing;

use App\Exceptions\ApiException;
use App\Models\Payment;
use App\Models\Plan;
use App\Models\User;
use Illuminate\Http\Request;
use Illuminate\Support\Facades\Http;

/** Paystack (NGN, GHS, ZAR, KES, USD). Docs: https://paystack.com/docs/api/ */
class PaystackGateway implements PaymentGateway
{
    public function name(): string
    {
        return 'paystack';
    }

    private function cfg(string $k): mixed
    {
        return config("metastudio.billing.gateways.paystack.$k");
    }

    public function isConfigured(): bool
    {
        return (bool) $this->cfg('secret');
    }

    public function supportsCurrency(string $currency): bool
    {
        return in_array(strtoupper($currency), $this->cfg('currencies'), true);
    }

    public function checkout(Payment $payment, User $user, ?Plan $plan, string $interval, string $callbackUrl): string
    {
        $body = ['email' => $user->email, 'amount' => $payment->amount_minor, 'currency' => $payment->currency,
            'reference' => $payment->reference, 'callback_url' => $callbackUrl,
            'metadata' => ['payment_uuid' => $payment->uuid, 'user_id' => $user->id, 'purpose' => $payment->purpose]];
        $code = $plan?->gateway_plan_codes['paystack'][$interval] ?? null;
        if ($code) {
            $body['plan'] = $code; // recurring subscription managed by Paystack
        }
        $r = Http::withToken($this->cfg('secret'))->acceptJson()->timeout(20)->post($this->cfg('base_url').'/transaction/initialize', $body);
        if (! $r->successful() || ! $r->json('status')) {
            throw new ApiException('The payment provider could not start checkout: '.($r->json('message') ?? 'unknown error'), 'payment_error', 502);
        }

        return $r->json('data.authorization_url');
    }

    public function parseWebhook(Request $request): ?array
    {
        $sig = (string) $request->header('x-paystack-signature');
        $expected = hash_hmac('sha512', $request->getContent(), (string) $this->cfg('secret'));
        if (! $this->isConfigured() || ! hash_equals($expected, $sig)) {
            return null;
        }
        $e = $request->json()->all();
        $d = $e['data'] ?? [];
        $type = match ($e['event'] ?? '') {
            'charge.success' => 'payment_succeeded',
            'invoice.payment_failed', 'charge.failed' => 'payment_failed',
            'subscription.disable', 'subscription.not_renew' => 'subscription_cancelled',
            default => 'ignored',
        };
        $periodEnd = isset($d['next_payment_date']) ? strtotime($d['next_payment_date']) : null;

        return ['type' => $type, 'reference' => $d['reference'] ?? ($d['transaction']['reference'] ?? null),
            'subscription_id' => $d['subscription_code'] ?? ($d['subscription']['subscription_code'] ?? null),
            'customer_id' => $d['customer']['customer_code'] ?? null, 'amount_minor' => isset($d['amount']) ? (int) $d['amount'] : null,
            'currency' => $d['currency'] ?? null, 'period_end' => $periodEnd, 'raw' => $e];
    }
}
