<?php

namespace App\Http\Controllers\Api\PublicApi;

use App\Exceptions\ApiException;
use App\Http\Controllers\Controller;
use App\Http\Present;
use App\Models\ApiKey;
use App\Models\ApiRequest;
use App\Models\ProcessingJob;
use App\Models\StoredFile;
use App\Services\CreditService;
use App\Services\FileIngestService;
use App\Services\JobService;
use App\Services\PlanService;
use App\Services\ToolRegistry;
use App\Support\OpenApiSpec;
use Illuminate\Http\Request;

class PublicApiController extends Controller
{
    private function key(Request $r): ApiKey
    {
        return $r->attributes->get('api_key');
    }

    public function tools(Request $request, ToolRegistry $registry, PlanService $plans)
    {
        $plan = $plans->planFor($request->user());

        return response()->json(['data' => array_values(array_map(fn ($t) => ToolRegistry::present($t), array_filter($registry->forPlan($plan), fn ($t) => $t['enabled'])))]);
    }

    public function upload(Request $request, FileIngestService $ingest)
    {
        $request->validate(['file' => ['required', 'file']]);
        $key = $this->key($request);

        return response()->json(['data' => Present::file($ingest->ingest($request->file('file'), $request->user(), $key->sandbox, $key->id))], 201);
    }

    public function file(Request $request, string $uuid)
    {
        return response()->json(['data' => Present::file($this->ownFile($request, $uuid))]);
    }

    public function deleteFile(Request $request, string $uuid, FileIngestService $ingest)
    {
        $ingest->purge($this->ownFile($request, $uuid));

        return response()->noContent();
    }

    public function createJob(Request $request, JobService $jobs)
    {
        $d = $request->validate(['tool' => ['required', 'string'], 'files' => ['required', 'array', 'min:1', 'max:200'], 'files.*' => ['uuid'], 'params' => ['nullable', 'array']]);
        $files = [];
        foreach ($d['files'] as $u) {
            $files[] = $this->ownFile($request, $u);
        }
        $key = $this->key($request);
        $job = $jobs->create($request->user(), $d['tool'], $files, $d['params'] ?? [], 'api', null, $key->id, $key->sandbox);

        return response()->json(['data' => $this->presentJob($job->fresh('inputs', 'steps'))], 202);
    }

    public function job(Request $request, string $uuid)
    {
        $job = ProcessingJob::where('uuid', $uuid)->where('user_id', $request->user()->id)->firstOrFail();

        return response()->json(['data' => $this->presentJob($job->load('inputs', 'steps'))]);
    }

    public function output(Request $request, string $uuid, string $fileUuid)
    {
        $job = ProcessingJob::where('uuid', $uuid)->where('user_id', $request->user()->id)->firstOrFail();
        $file = $job->outputs()->where('uuid', $fileUuid)->firstOrFail();
        abort_unless(is_file($file->absolutePath()), 404);

        return response()->download($file->absolutePath(), $file->original_name, ['Content-Type' => $file->mime, 'X-Content-Type-Options' => 'nosniff']);
    }

    public function usage(Request $request, PlanService $plans, CreditService $credits)
    {
        $u = $request->user();
        $plan = $plans->planFor($u);

        return response()->json(['plan' => $plan->slug, 'credits_balance' => $credits->balance($u), 'jobs_today' => $plans->jobsToday($u),
            'daily_limit' => (int) $plan->limit('daily_jobs'), 'rate_limit_per_minute' => (int) $plan->limit('api_requests_per_minute'),
            'requests_today' => ApiRequest::where('api_key_id', $this->key($request)->id)->where('created_at', '>=', now()->startOfDay())->count()]);
    }

    public function openapi()
    {
        return response()->json(OpenApiSpec::build());
    }

    private function ownFile(Request $request, string $uuid): StoredFile
    {
        return StoredFile::where('uuid', $uuid)->where('user_id', $request->user()->id)->first()
            ?? throw new ApiException('File not found.', 'not_found', 404);
    }

    private function presentJob(ProcessingJob $job): array
    {
        $out = Present::job($job);
        foreach ($out['outputs'] as &$o) {
            $o['download_url'] = "/api/public/v1/jobs/{$job->uuid}/outputs/{$o['uuid']}";
            unset($o['preview_url']);
        }
        foreach ($out['inputs'] as &$i) {
            unset($i['preview_url']);
        }

        return $out;
    }
}
