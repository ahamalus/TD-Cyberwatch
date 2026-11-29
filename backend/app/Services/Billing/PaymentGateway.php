<?php

namespace App\Services\Billing;

use App\Models\Payment;
use App\Models\Plan;
use App\Models\User;
use Illuminate\Http\Request;

interface PaymentGateway
{
    public function name(): string;

    public function isConfigured(): bool;

    public function supportsCurrency(string $currency): bool;

    /** Start a hosted checkout; returns the URL to redirect the customer to. */
    public function checkout(Payment $payment, User $user, ?Plan $plan, string $interval, string $callbackUrl): string;

    /**
     * Verify the webhook signature and normalise the event.
     *
     * @return array{type: string, reference: ?string, subscription_id: ?string, customer_id: ?string, amount_minor: ?int, currency: ?string, period_end: ?int, raw: array}|null
     *                                                                                                                                                                     null when the signature is invalid
     */
    public function parseWebhook(Request $request): ?array;
}
