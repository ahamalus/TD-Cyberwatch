<?php

namespace App\Services;

use App\Models\AiProvider;

/** Resolves the active AI provider. Credentials stay server-side and are passed to the worker per job, never stored in params. */
class AiProviderService
{
    public function active(): ?AiProvider
    {
        return AiProvider::where('active', true)->orderByDesc('is_default')->first();
    }

    public function isConfigured(): bool
    {
        return $this->active() !== null || (env('MS_AI_PROVIDER') && env('MS_AI_PROVIDER') !== 'none');
    }

    /** Transient worker params (prefixed with _) — added at dispatch time, never persisted. */
    public function workerParams(): array
    {
        $p = $this->active();
        if (! $p) {
            return [];
        }

        return array_filter(['_provider' => $p->driver, '_model' => $p->model, '_api_key' => $p->api_key,
            '_base_url' => $p->base_url, '_effort' => $p->effort]);
    }
}
