<?php

namespace App\Services;

use App\Jobs\DeliverWebhook;
use App\Models\User;
use App\Models\Webhook;
use App\Models\WebhookDelivery;
use Illuminate\Support\Str;

class WebhookDispatcher
{
    public const EVENTS = ['job.completed', 'job.failed', 'batch.completed', 'signature.completed'];

    public function dispatch(User $user, string $event, array $data): void
    {
        $hooks = Webhook::where('user_id', $user->id)->where('active', true)->get()
            ->filter(fn ($h) => in_array($event, $h->events ?? [], true));
        foreach ($hooks as $hook) {
            $delivery = WebhookDelivery::create(['webhook_id' => $hook->id, 'event' => $event, 'payload' => [
                'id' => 'evt_'.Str::lower(Str::random(24)), 'event' => $event, 'created_at' => now()->toIso8601String(), 'data' => $data,
            ]]);
            DeliverWebhook::dispatch($delivery->id)->onQueue('default');
        }
    }

    public static function sign(string $secret, string $body, int $timestamp): string
    {
        return 't='.$timestamp.',v1='.hash_hmac('sha256', $timestamp.'.'.$body, $secret);
    }
}
