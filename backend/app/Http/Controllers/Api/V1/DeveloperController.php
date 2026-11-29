<?php

namespace App\Http\Controllers\Api\V1;

use App\Exceptions\ApiException;
use App\Http\Controllers\Controller;
use App\Models\ApiKey;
use App\Models\Webhook;
use App\Models\WebhookDelivery;
use App\Services\AuditLogger;
use App\Services\WebhookDispatcher;
use App\Jobs\DeliverWebhook;
use App\Support\SafeUrl;
use Illuminate\Http\Request;
use Illuminate\Support\Str;

class DeveloperController extends Controller
{
    public function keys(Request $request)
    {
        return response()->json(['data' => ApiKey::where('user_id', $request->user()->id)->whereNull('revoked_at')->latest()->get()
            ->map(fn ($k) => ['uuid' => $k->uuid, 'name' => $k->name, 'prefix' => $k->prefix, 'sandbox' => $k->sandbox, 'environment' => $k->sandbox ? 'test' : 'live',
                'last_used_at' => $k->last_used_at, 'expires_at' => $k->expires_at, 'created_at' => $k->created_at])]);
    }

    public function createKey(Request $request)
    {
        $data = $request->validate(['name' => ['required', 'string', 'max:80'], 'sandbox' => ['boolean'], 'environment' => ['nullable', 'in:live,test'], 'expires_in_days' => ['nullable', 'integer', 'min:1', 'max:730']]);
        if (ApiKey::where('user_id', $request->user()->id)->whereNull('revoked_at')->count() >= 20) {
            throw new ApiException('You can have at most 20 active API keys.', 'conflict', 409);
        }
        $sandbox = (bool) ($data['sandbox'] ?? false) || ($data['environment'] ?? null) === 'test';
        $secret = ($sandbox ? 'tdms_test_' : 'tdms_live_').Str::random(40);
        $key = ApiKey::create(['user_id' => $request->user()->id, 'organisation_id' => $request->user()->current_organisation_id,
            'name' => strip_tags($data['name']), 'prefix' => substr($secret, 0, 14), 'key_hash' => hash('sha256', $secret),
            'sandbox' => $sandbox, 'expires_at' => isset($data['expires_in_days']) ? now()->addDays($data['expires_in_days']) : null]);
        AuditLogger::log('api_key.created', $key, ['sandbox' => $sandbox]);

        return response()->json(['data' => ['uuid' => $key->uuid, 'name' => $key->name, 'prefix' => $key->prefix, 'sandbox' => $sandbox, 'environment' => $sandbox ? 'test' : 'live', 'created_at' => $key->created_at],
            'secret' => $secret], 201);
    }

    public function revokeKey(Request $request, string $uuid)
    {
        $key = ApiKey::where('uuid', $uuid)->where('user_id', $request->user()->id)->firstOrFail();
        $key->update(['revoked_at' => now()]);
        AuditLogger::log('api_key.revoked', $key);

        return response()->noContent();
    }

    public function webhooks(Request $request)
    {
        return response()->json(['data' => Webhook::where('user_id', $request->user()->id)->latest()->get()
            ->map(fn ($w) => ['uuid' => $w->uuid, 'url' => $w->url, 'events' => $w->events, 'active' => $w->active,
                'last_status' => $w->last_status, 'last_delivered_at' => $w->last_delivered_at, 'last_delivery_at' => $w->last_delivered_at,
                'recent_deliveries' => $w->deliveries()->latest()->limit(5)->get(['event', 'status', 'attempts', 'created_at'])])]);
    }

    public function createWebhook(Request $request)
    {
        $data = $request->validate(['url' => ['required', 'url:https', 'max:500'], 'events' => ['required', 'array', 'min:1'],
            'events.*' => ['in:'.implode(',', WebhookDispatcher::EVENTS)]]);
        if (! SafeUrl::isPublicHttps($data['url'])) {
            throw new ApiException('Webhook URLs must be public HTTPS endpoints.', 'validation_failed', 422);
        }
        $secret = 'whsec_'.Str::random(40);
        $hook = Webhook::create(['user_id' => $request->user()->id, 'organisation_id' => $request->user()->current_organisation_id,
            'url' => $data['url'], 'events' => array_values(array_unique($data['events'])), 'secret' => $secret]);
        AuditLogger::log('webhook.created', $hook);

        return response()->json(['data' => ['uuid' => $hook->uuid, 'url' => $hook->url, 'events' => $hook->events], 'secret' => $secret], 201);
    }

    public function deleteWebhook(Request $request, string $uuid)
    {
        Webhook::where('uuid', $uuid)->where('user_id', $request->user()->id)->firstOrFail()->delete();

        return response()->noContent();
    }

    public function testWebhook(Request $request, string $uuid)
    {
        $hook = Webhook::where('uuid', $uuid)->where('user_id', $request->user()->id)->firstOrFail();
        $d = WebhookDelivery::create(['webhook_id' => $hook->id, 'event' => 'webhook.test', 'payload' => [
            'id' => 'evt_'.Str::lower(Str::random(24)), 'event' => 'webhook.test', 'created_at' => now()->toIso8601String(), 'data' => ['test' => true]]]);
        DeliverWebhook::dispatch($d->id);

        return response()->json(['message' => 'Test delivery queued.']);
    }
}
