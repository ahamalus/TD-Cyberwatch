<?php

namespace App\Jobs;

use App\Models\AiUsage;
use App\Models\FileComparison;
use App\Models\FileMetadata;
use App\Models\FileVersion;
use App\Models\MetadataField;
use App\Models\ProcessingJob;
use App\Models\ProcessingResult;
use App\Models\Report;
use App\Models\UsageRecord;
use App\Notifications\JobFinished;
use App\Services\AiProviderService;
use App\Services\CreditService;
use App\Services\FileIngestService;
use App\Services\ProcessingClient;
use App\Services\ToolRegistry;
use App\Services\WebhookDispatcher;
use Illuminate\Bus\Queueable;
use Illuminate\Contracts\Queue\ShouldBeEncrypted;
use Illuminate\Contracts\Queue\ShouldQueue;
use Illuminate\Foundation\Bus\Dispatchable;
use Illuminate\Queue\InteractsWithQueue;
use Illuminate\Queue\SerializesModels;
use Illuminate\Support\Facades\DB;
use Illuminate\Support\Facades\Log;

/**
 * Executes one processing job on the processing service. The payload contains secret params (passwords) and is
 * therefore encrypted on the queue (ShouldBeEncrypted). Transient engine failures are retried with backoff;
 * classified user errors (bad password, wrong format…) fail immediately with a meaningful message.
 */
class RunProcessingJob implements ShouldBeEncrypted, ShouldQueue
{
    use Dispatchable, InteractsWithQueue, Queueable, SerializesModels;

    public int $tries = 3;

    public int $timeout = 960;

    public bool $failOnTimeout = true;

    private const RETRYABLE = ['engine_unreachable', 'engine_timeout', 'engine_unavailable', 'internal_error', 'ai_rate_limited', 'ai_unreachable'];

    public function __construct(public int $jobId, public array $params, public bool $sandbox = false) {}

    public function backoff(): array
    {
        return [10, 60, 180];
    }

    public function handle(ProcessingClient $client, FileIngestService $files, CreditService $credits, AiProviderService $ai): void
    {
        $job = ProcessingJob::with('inputs', 'user')->find($this->jobId);
        if (! $job || $job->status === 'cancelled' || $job->isTerminal()) {
            return;
        }
        $inputs = $job->inputs;
        if ($inputs->contains(fn ($f) => $f->trashed())) {
            $this->fail_($job, 'gone', 'An input file was deleted before processing started.');

            return;
        }

        $job->update(['status' => 'processing', 'started_at' => $job->started_at ?? now(), 'progress' => 10, 'attempts' => $this->attempts()]);
        $job->step('processing', 'running', 'Processing with '.$job->operation);

        $params = $this->params;
        if (str_starts_with($job->operation, 'ai.')) {
            $params = array_merge($params, $ai->workerParams());
        }
        $outDir = 'results/'.$job->created_at->format('Y/m/d').'/'.$job->uuid.'/a'.$this->attempts();
        $res = $client->run($job->operation,
            $inputs->map(fn ($f) => ['path' => $f->sharedPath(), 'name' => $f->original_name])->all(), $params, $outDir);

        if (! $res['ok']) {
            $err = $res['body']['error'] ?? ['code' => 'engine_error', 'message' => 'The processing engine returned an unexpected response.'];
            $job->step('processing', 'failed', $err['message']);
            if (in_array($err['code'], self::RETRYABLE, true) && $this->attempts() < $this->tries) {
                $job->update(['status' => 'queued', 'progress' => 0, 'error_code' => $err['code'], 'error_message' => $err['message']]);
                $this->release($this->backoff()[$this->attempts() - 1] ?? 60);

                return;
            }
            $this->fail_($job, $err['code'], $err['message'], $err['details'] ?? []);

            return;
        }

        $body = $res['body'];
        $job->step('processing', 'done', 'Engine finished in '.($body['duration_ms'] ?? 0).' ms');
        $job->update(['status' => 'verifying', 'progress' => 85]);
        $job->step('verifying', 'running', 'Verifying and storing outputs');

        try {
            DB::transaction(function () use ($job, $body, $files, $credits, $inputs) {
                $parent = $inputs->first();
                foreach ($body['outputs'] as $out) {
                    $stored = $files->registerOutput($out, $job, $parent);
                    ProcessingResult::create(['processing_job_id' => $job->id, 'file_id' => $stored->id, 'role' => $out['role'] ?? 'result']);
                    if (($out['role'] ?? 'result') === 'result' && $parent && $inputs->count() === 1
                        && $stored->detected_format === $parent->detected_format && $this->isModification($job->operation)) {
                        $root = $parent->parent_file_id ? $parent->parent : $parent;
                        $version = (int) FileVersion::where('file_id', $root->id)->max('version') + 1;
                        FileVersion::create(['file_id' => $root->id, 'version_file_id' => $stored->id, 'version' => $version,
                            'processing_job_id' => $job->id, 'change_summary' => $job->tool_slug]);
                    }
                }
                $this->persistDomainRecords($job, $body['data'] ?? []);

                $tool = app(ToolRegistry::class)->find($job->tool_slug);
                $cost = ($this->sandbox || str_starts_with($job->tool_slug, 'internal:')) ? 0 : (int) ($tool['credits'] ?? 0);
                if ($cost > 0 && $job->user) {
                    $credits->apply($job->user, -$cost, 'job', ['processing_job_id' => $job->id]);
                }
                $job->update([
                    'status' => 'completed', 'progress' => 100, 'finished_at' => now(), 'credits_charged' => $cost,
                    'result_data' => $this->trimResult($body['data'] ?? []), 'warnings' => $body['warnings'] ?? [],
                    'duration_ms' => $body['duration_ms'] ?? null, 'error_code' => null, 'error_message' => null,
                ]);
                $job->step('verifying', 'done', count($body['outputs']).' output file(s) verified');
                $this->recordUsage($job, true, $inputs->sum('size'), collect($body['outputs'])->sum('size'), $cost, $tool);
            });
        } catch (\Throwable $e) {
            Log::error('Job finalisation failed', ['job' => $job->uuid, 'error' => $e->getMessage()]);
            $this->fail_($job, 'storage_error', 'The result could not be stored safely.');

            return;
        }

        $this->afterTerminal($job->fresh());
    }

    public function failed(\Throwable $e): void
    {
        $job = ProcessingJob::find($this->jobId);
        if ($job && ! $job->isTerminal()) {
            Log::error('Processing job crashed', ['job' => $job->uuid, 'error' => $e->getMessage()]);
            $this->fail_($job, 'internal_error', 'Processing could not be completed. Please try again.');
        }
    }

    private function fail_(ProcessingJob $job, string $code, string $message, array $details = []): void
    {
        $job->update(['status' => 'failed', 'error_code' => $code, 'error_message' => $message, 'finished_at' => now(), 'progress' => 0,
            'result_data' => $details ? ['error_details' => $details] : $job->result_data]);
        $tool = app(ToolRegistry::class)->find($job->tool_slug);
        $this->recordUsage($job, false, $job->inputs()->sum('size'), 0, 0, $tool);
        $this->afterTerminal($job->fresh());
    }

    private function afterTerminal(ProcessingJob $job): void
    {
        $job->batch?->refreshCounters();
        if (! $job->user || str_starts_with($job->tool_slug, 'internal:')) {
            return;
        }
        $event = $job->status === 'completed' ? 'job.completed' : 'job.failed';
        app(WebhookDispatcher::class)->dispatch($job->user, $event, ['job_uuid' => $job->uuid, 'tool' => $job->tool_slug,
            'status' => $job->status, 'error_code' => $job->error_code]);
        if ($job->batch && in_array($job->batch->fresh()->status, ['completed', 'completed_with_errors', 'failed'], true)
            && $job->batch->fresh()->finished_at?->gt(now()->subSeconds(5))) {
            app(WebhookDispatcher::class)->dispatch($job->user, 'batch.completed', ['batch_uuid' => $job->batch->uuid, 'status' => $job->batch->fresh()->status]);
        }
        if ($job->source !== 'batch' && ($job->duration_ms ?? 0) > 15000) {
            $job->user->notify(new JobFinished($job));
        }
    }

    private function isModification(string $op): bool
    {
        return in_array($op, ['metadata.edit', 'metadata.remove', 'metadata.copy', 'pdf.organize', 'pdf.rotate', 'pdf.remove_pages',
            'pdf.crop', 'pdf.watermark', 'pdf.page_numbers', 'pdf.header_footer', 'pdf.stamp', 'pdf.annotate', 'pdf.edit_text',
            'pdf.redact', 'pdf.protect', 'pdf.unlock', 'pdf.compress', 'pdf.flatten', 'pdf.sign_electronic', 'pdf.sign_digital',
            'pdf.add_text', 'pdf.background', 'pdf.form_fields', 'pdf.create_form', 'pdf.repair', 'pdf.linearize', 'pdf.duplicate_pages',
            'pdf.insert_blank', 'pdf.insert_pdf'], true);
    }

    /** Store structured metadata (searchable core fields + extensible field rows), comparisons, reports, AI usage. */
    private function persistDomainRecords(ProcessingJob $job, array $data): void
    {
        $first = $job->inputs->first();
        if ($job->operation === 'metadata.extract' && $first && isset($data['groups'])) {
            $s = $data['summary'] ?? [];
            $meta = FileMetadata::updateOrCreate(['file_id' => $first->id], [
                'title' => mb_substr((string) ($s['title'] ?? ''), 0, 250) ?: null,
                'author' => mb_substr((string) ($s['author'] ?? ''), 0, 250) ?: null,
                'software' => mb_substr((string) ($s['software'] ?? ''), 0, 250) ?: null,
                'camera' => mb_substr((string) ($s['camera'] ?? ''), 0, 250) ?: null,
                'created_at_raw' => mb_substr((string) ($s['created'] ?? ''), 0, 250) ?: null,
                'gps_latitude' => $data['gps']['latitude'] ?? null,
                'gps_longitude' => $data['gps']['longitude'] ?? null,
                'field_count' => (int) ($data['field_count'] ?? 0),
                'summary' => $s, 'groups' => $data['groups'], 'editable' => $data['editable'] ?? null, 'extracted_at' => now(),
            ]);
            $meta->fields()->delete();
            $rows = [];
            foreach ($data['groups'] as $group => $tags) {
                foreach ($tags as $name => $value) {
                    $rows[] = ['file_metadata_id' => $meta->id, 'group' => mb_substr($group, 0, 64), 'name' => mb_substr($name, 0, 128),
                        'value' => mb_substr(is_scalar($value) ? (string) $value : json_encode($value), 0, 5000)];
                }
            }
            foreach (array_chunk($rows, 500) as $chunk) {
                MetadataField::insert($chunk);
            }
        }
        if (str_ends_with($job->operation, '.compare') && $job->inputs->count() === 2) {
            FileComparison::create(['user_id' => $job->user_id, 'file_a_id' => $job->inputs[0]->id, 'file_b_id' => $job->inputs[1]->id,
                'processing_job_id' => $job->id, 'type' => $job->operation, 'summary' => array_intersect_key($data, array_flip(['identical', 'identical_text', 'same_content', 'similarity', 'total_changed_lines']))]);
        }
        if (in_array($job->operation, ['forensics.analyze', 'metadata.export', 'ai.report', 'ai.contract_review', 'ai.summarize'], true)) {
            Report::create(['user_id' => $job->user_id, 'processing_job_id' => $job->id, 'file_id' => $first?->id,
                'type' => explode('.', $job->operation)[0], 'title' => $job->tool_slug.' — '.($first?->original_name ?? '')]);
        }
        if (isset($data['ai']['model'])) {
            AiUsage::create(['user_id' => $job->user_id, 'processing_job_id' => $job->id, 'ai_provider_id' => app(AiProviderService::class)->active()?->id,
                'model' => $data['ai']['model'], 'input_tokens' => (int) ($data['ai']['input_tokens'] ?? 0), 'output_tokens' => (int) ($data['ai']['output_tokens'] ?? 0)]);
        }
    }

    private function trimResult(array $data): array
    {
        $json = json_encode($data);
        if (strlen($json) <= 2 * 1024 * 1024) {
            return $data;
        }
        unset($data['raw'], $data['before'], $data['after']);

        return $data + ['truncated' => true];
    }

    private function recordUsage(ProcessingJob $job, bool $ok, int $in, int $out, int $credits, ?array $tool): void
    {
        if (str_starts_with($job->tool_slug, 'internal:')) {
            return;
        }
        UsageRecord::create(['user_id' => $job->user_id, 'organisation_id' => $job->organisation_id, 'processing_job_id' => $job->id,
            'api_key_id' => $job->api_key_id, 'tool_slug' => $job->tool_slug, 'category' => $tool['category'] ?? 'unknown',
            'file_format' => $job->inputs()->first()?->detected_format, 'bytes_in' => $in, 'bytes_out' => $out, 'credits' => $credits,
            'succeeded' => $ok, 'duration_ms' => $job->duration_ms, 'usage_date' => now()->toDateString()]);
    }
}
