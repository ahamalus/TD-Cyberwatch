<?php

namespace App\Services;

use App\Exceptions\ApiException;
use App\Jobs\RunProcessingJob;
use App\Models\ProcessingBatch;
use App\Models\ProcessingJob;
use App\Models\StoredFile;
use App\Models\User;
use Illuminate\Support\Facades\DB;

class JobService
{
    public function __construct(private ToolRegistry $tools, private PlanService $plans) {}

    /**
     * Validate, authorise and queue a job.
     *
     * @param  array<StoredFile>  $files
     * @param  array  $secretParams  passwords etc. carried to the worker via the encrypted queue payload only
     */
    public function create(User $user, string $toolSlug, array $files, array $params, string $source = 'web',
        ?ProcessingBatch $batch = null, ?int $apiKeyId = null, bool $sandbox = false, bool $internal = false): ProcessingJob
    {
        $tool = $internal ? $this->tools->internal($toolSlug) : $this->tools->findOrFail($toolSlug);
        $count = count($files);
        if ($count < $tool['min_files'] || $count > $tool['max_files']) {
            $range = $tool['min_files'] === $tool['max_files'] ? $tool['min_files'] : "{$tool['min_files']}–{$tool['max_files']}";
            throw new ApiException("{$tool['name']} needs {$range} file(s); {$count} provided.", 'validation_failed', 422);
        }
        $this->checkFormats($tool, $files);
        $clean = $internal ? $params : ToolRegistry::validateParams($tool, $params);
        if (! $internal && ! $batch) {
            $this->plans->authorise($user, $tool, 1, $sandbox);
        }

        $job = DB::transaction(function () use ($user, $tool, $files, $clean, $source, $batch, $apiKeyId, $sandbox, $internal) {
            $job = ProcessingJob::create([
                'user_id' => $user->id,
                'organisation_id' => $user->current_organisation_id,
                'batch_id' => $batch?->id,
                'api_key_id' => $apiKeyId,
                'tool_slug' => $internal ? 'internal:'.$tool['slug'] : $tool['slug'],
                'operation' => $tool['operation'],
                'status' => 'pending',
                'queue' => $this->plans->queueFor($user),
                'params' => ToolRegistry::stripSecrets($tool, $clean),
                'source' => $source,
                'expires_at' => now()->addHours($sandbox ? 1 : $this->plans->retentionHours($user)),
            ]);
            foreach (array_values($files) as $i => $f) {
                $job->inputs()->attach($f->id, ['position' => $i]);
            }
            $job->step('validating', 'done', 'Files and settings validated');

            return $job;
        });

        $job->update(['status' => 'queued', 'queued_at' => now()]);
        $job->step('queued', 'done', 'Waiting for a processing worker');
        RunProcessingJob::dispatch($job->id, $clean, $sandbox)->onQueue($job->queue);

        return $job->fresh();
    }

    public function createBatch(User $user, string $toolSlug, array $files, array $params, ?int $apiKeyId = null): ProcessingBatch
    {
        $tool = $this->tools->findOrFail($toolSlug);
        $plan = $this->plans->planFor($user);
        $maxBatch = (int) $plan->limit('batch_size', 1);
        if (count($files) < 1) {
            throw new ApiException('Add at least one file to the batch.', 'validation_failed', 422);
        }
        if (count($files) > $maxBatch) {
            throw new ApiException("Your {$plan->name} plan allows batches of up to {$maxBatch} files.", 'plan_required', 403, ['required_plan' => 'professional']);
        }
        if ($tool['min_files'] > 1) {
            throw new ApiException("{$tool['name']} combines several files and cannot be run as a per-file batch.", 'validation_failed', 422);
        }
        $this->plans->authorise($user, $tool, count($files));
        ToolRegistry::validateParams($tool, $params);

        $batch = ProcessingBatch::create(['user_id' => $user->id, 'organisation_id' => $user->current_organisation_id,
            'tool_slug' => $toolSlug, 'params' => ToolRegistry::stripSecrets($tool, $params), 'total_jobs' => count($files), 'status' => 'queued']);
        foreach ($files as $f) {
            try {
                $this->create($user, $toolSlug, [$f], $params, 'batch', $batch, $apiKeyId);
            } catch (ApiException $e) {
                // incompatible file: record a failed job so the batch report explains it
                $job = ProcessingJob::create(['user_id' => $user->id, 'batch_id' => $batch->id, 'tool_slug' => $toolSlug,
                    'operation' => $tool['operation'], 'status' => 'failed', 'source' => 'batch', 'error_code' => $e->errorCode,
                    'error_message' => $e->getMessage(), 'finished_at' => now()]);
                $job->inputs()->attach($f->id, ['position' => 0]);
            }
        }
        $batch->refreshCounters();

        return $batch->fresh();
    }

    public function cancel(ProcessingJob $job): void
    {
        if (! in_array($job->status, ['pending', 'queued'], true)) {
            throw new ApiException('Only jobs that have not started can be cancelled.', 'conflict', 409);
        }
        $job->update(['status' => 'cancelled', 'finished_at' => now()]);
        $job->step('cancelled', 'done', 'Cancelled by user');
        $job->batch?->refreshCounters();
    }

    public function retry(ProcessingJob $job, array $secretParams = []): ProcessingJob
    {
        if ($job->status !== 'failed') {
            throw new ApiException('Only failed jobs can be retried.', 'conflict', 409);
        }
        $files = $job->inputs()->get()->all();
        if (collect($files)->contains(fn ($f) => $f->trashed())) {
            throw new ApiException('The original files have expired. Upload them again.', 'gone', 410);
        }
        $new = $this->create($job->user, $job->tool_slug, $files, array_merge($job->params ?? [], $secretParams), $job->source, $job->batch);
        if ($job->batch) {
            $job->delete();
            $job->batch->refreshCounters();
        }

        return $new;
    }

    private function checkFormats(array $tool, array $files): void
    {
        if (in_array('*', $tool['accepts'], true)) {
            return;
        }
        $primary = $files[0] ?? null;
        if ($primary && ! $this->formatAccepted($tool['accepts'], $primary)) {
            throw new ApiException("{$tool['name']} does not accept ".strtoupper($primary->detected_format)." files.", 'unsupported_format', 415);
        }
    }

    private function formatAccepted(array $accepts, StoredFile $f): bool
    {
        $map = \App\Support\FileTypeDetector::EXTENSIONS;
        $exts = $map[$f->detected_format] ?? [$f->detected_format];
        if ($f->detected_format === 'ole' || $f->detected_format === 'odf' || $f->detected_format === 'txt') {
            $exts[] = (string) $f->extension; // container formats: the extension disambiguates doc/xls/ppt etc.
        }

        return (bool) array_intersect($accepts, $exts);
    }
}
