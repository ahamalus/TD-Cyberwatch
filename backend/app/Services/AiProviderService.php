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
        $fallback = (string) config('metastudio.ai.processing_default_provider', 'none');

        return $this->active() !== null || ($fallback !== '' && $fallback !== 'none');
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
