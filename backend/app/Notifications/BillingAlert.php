<?php

namespace App\Notifications;

use Illuminate\Notifications\Messages\MailMessage;
use Illuminate\Notifications\Notification;

/** Dunning and lifecycle notices: payment_failed | checkout_failed | expired | downgraded | downgrade_needs_checkout */
class BillingAlert extends Notification
{
    public function __construct(public string $kind, public string $plan) {}

    public function via(object $notifiable): array
    {
        return ['mail', 'database'];
    }

    private function text(): array
    {
        return match ($this->kind) {
            'payment_failed' => ['Payment failed', "We couldn't renew your {$this->plan} subscription. Please update your payment method to avoid interruption."],
            'checkout_failed' => ['Payment not completed', "Your payment for {$this->plan} was declined. No charge was made."],
            'expired' => ['Subscription expired', "Your {$this->plan} subscription has ended after repeated payment failures. Your account is now on the Free plan."],
            'downgraded' => ['Plan changed', "Your scheduled change to {$this->plan} is now active."],
            'downgrade_needs_checkout' => ['Action needed for your plan change', "Your previous plan has ended. Complete checkout to start {$this->plan}; until then you are on the Free plan."],
            default => ['Billing update', 'There is an update about your subscription.'],
        };
    }

    public function toMail(object $notifiable): MailMessage
    {
        [$title, $msg] = $this->text();

        return (new MailMessage)->subject($title.' — TrustData MetaStudio')->line($msg)
            ->action('Open billing', rtrim(config('metastudio.frontend_url'), '/').'/billing');
    }

    public function toArray(object $notifiable): array
    {
        [$title, $msg] = $this->text();

        return ['type' => 'billing', 'kind' => $this->kind, 'title' => $title, 'message' => $msg];
    }
}
