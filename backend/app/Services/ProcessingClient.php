<?php

namespace App\Services;

use Illuminate\Http\Client\ConnectionException;
use Illuminate\Support\Facades\Http;

/** Authenticated client for the internal processing service. */
class ProcessingClient
{
    /** @return array{ok:bool, status:int, body:array} */
    public function run(string $operation, array $inputs, array $params, string $outputDir): array
    {
        try {
            $resp = Http::withToken((string) config('metastudio.processing.token'))
                ->acceptJson()
                ->timeout((int) config('metastudio.processing.timeout'))
                ->connectTimeout(10)
                ->post(rtrim(config('metastudio.processing.url'), '/').'/v1/run', [
                    'operation' => $operation,
                    'inputs' => $inputs,
                    'params' => (object) $params,
                    'output_dir' => $outputDir,
                ]);
        } catch (ConnectionException $e) {
            return ['ok' => false, 'status' => 503, 'body' => ['error' => ['code' => 'engine_unreachable',
                'message' => 'The processing service is unreachable. The job will be retried.']]];
        }
        $body = $resp->json() ?? [];

        return ['ok' => $resp->successful() && ($body['ok'] ?? false), 'status' => $resp->status(), 'body' => $body];
    }

    public function health(): array
    {
        try {
            $r = Http::timeout(5)->get(rtrim(config('metastudio.processing.url'), '/').'/health');

            return $r->successful() ? $r->json() : ['status' => 'down'];
        } catch (\Throwable) {
            return ['status' => 'down'];
        }
    }
}
