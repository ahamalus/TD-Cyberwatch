<?php

namespace App\Jobs;

use App\Models\WebhookDelivery;
use App\Services\WebhookDispatcher;
use App\Support\SafeUrl;
use Illuminate\Bus\Queueable;
use Illuminate\Contracts\Queue\ShouldQueue;
use Illuminate\Foundation\Bus\Dispatchable;
use Illuminate\Queue\InteractsWithQueue;
use Illuminate\Support\Facades\Http;

class DeliverWebhook implements ShouldQueue
{
    use Dispatchable, InteractsWithQueue, Queueable;

    public int $tries = 5;

    public function __construct(public int $deliveryId) {}

    public function backoff(): array
    {
        return [10, 60, 300, 1800];
    }

    public function handle(): void
    {
        $d = WebhookDelivery::with('webhook')->find($this->deliveryId);
        if (! $d || ! $d->webhook || ! $d->webhook->active) {
            return;
        }
        $hook = $d->webhook;
        // SSRF guard: re-resolve at delivery time (DNS may have changed since registration)
        if (! SafeUrl::isPublicHttps($hook->url)) {
            $d->update(['status' => 0, 'attempts' => $d->attempts + 1, 'response_excerpt' => 'Blocked: URL resolves to a non-public address.']);

            return;
        }
        $body = json_encode($d->payload);
        $ts = time();
        try {
            $r = Http::timeout(10)->withoutRedirecting()->withHeaders([
                'Content-Type' => 'application/json',
                'User-Agent' => 'TrustData-MetaStudio-Webhooks/1.0',
                'X-MetaStudio-Event' => $d->event,
                'X-MetaStudio-Signature' => WebhookDispatcher::sign($hook->secret, $body, $ts),
            ])->withBody($body, 'application/json')->post($hook->url);
            $status = $r->status();
            $excerpt = mb_substr($r->body(), 0, 500);
        } catch (\Throwable $e) {
            $status = 0;
            $excerpt = mb_substr($e->getMessage(), 0, 500);
        }
        $d->update(['status' => $status, 'attempts' => $d->attempts + 1, 'response_excerpt' => $excerpt,
            'delivered_at' => $status >= 200 && $status < 300 ? now() : null]);
        $hook->update(['last_status' => $status, 'last_delivered_at' => now(),
            'consecutive_failures' => $status >= 200 && $status < 300 ? 0 : $hook->consecutive_failures + 1]);
        if ($hook->fresh()->consecutive_failures >= 50) {
            $hook->update(['active' => false]); // auto-disable persistently failing endpoints
        }
        if (! ($status >= 200 && $status < 300)) {
            $this->release($this->backoff()[$this->attempts() - 1] ?? 3600);
        }
    }
}
