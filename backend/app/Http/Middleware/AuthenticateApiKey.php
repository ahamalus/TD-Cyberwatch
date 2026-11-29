<?php

namespace App\Http\Middleware;

use App\Models\ApiKey;
use App\Models\ApiRequest;
use App\Services\PlanService;
use Closure;
use Illuminate\Http\Request;
use Illuminate\Support\Facades\RateLimiter;

/** Bearer API-key authentication, per-key per-plan rate limiting, and request logging for the public API. */
class AuthenticateApiKey
{
    public function handle(Request $request, Closure $next)
    {
        $start = microtime(true);
        $token = (string) $request->bearerToken();
        $key = str_starts_with($token, 'tdms_') ? ApiKey::with('user')->where('key_hash', hash('sha256', $token))->first() : null;
        if (! $key || ! $key->isUsable() || ! $key->user || $key->user->status !== 'active') {
            return response()->json(['message' => 'Invalid or revoked API key.', 'code' => 'unauthenticated'], 401);
        }
        $limit = (int) app(PlanService::class)->planFor($key->user)->limit('api_requests_per_minute', 10);
        $bucket = 'api-key:'.$key->id;
        if (RateLimiter::tooManyAttempts($bucket, $limit)) {
            return response()->json(['message' => 'Rate limit exceeded.', 'code' => 'rate_limited'], 429)
                ->withHeaders(['Retry-After' => RateLimiter::availableIn($bucket), 'X-RateLimit-Limit' => $limit, 'X-RateLimit-Remaining' => 0]);
        }
        RateLimiter::hit($bucket, 60);
        $request->setUserResolver(fn () => $key->user);
        $request->attributes->set('api_key', $key);
        if (! $key->last_used_at || $key->last_used_at->lt(now()->subMinute())) {
            $key->forceFill(['last_used_at' => now()])->saveQuietly();
        }

        $response = $next($request);
        $response->headers->set('X-RateLimit-Limit', (string) $limit);
        $response->headers->set('X-RateLimit-Remaining', (string) max(0, RateLimiter::remaining($bucket, $limit)));
        ApiRequest::create(['api_key_id' => $key->id, 'user_id' => $key->user_id, 'method' => $request->method(),
            'path' => mb_substr($request->path(), 0, 255), 'status' => $response->getStatusCode(),
            'duration_ms' => (int) ((microtime(true) - $start) * 1000), 'ip' => $request->ip(), 'created_at' => now()]);

        return $response;
    }
}
