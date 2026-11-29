<?php

namespace App\Http;

use App\Models\Plan;
use App\Models\ProcessingBatch;
use App\Models\ProcessingJob;
use App\Models\StoredFile;
use App\Models\User;
use App\Services\CreditService;
use App\Services\PlanService;
use App\Services\ToolRegistry;

/** JSON representations shared by the application and public APIs. */
final class Present
{
    public static function file(StoredFile $f, bool $detail = false): array
    {
        $out = [
            'uuid' => $f->uuid, 'name' => $f->original_name, 'kind' => $f->kind, 'size' => (int) $f->size, 'mime' => $f->mime,
            'format' => $f->detected_format, 'family' => $f->family, 'extension_mismatch' => (bool) $f->extension_mismatch,
            'sha256' => $f->sha256, 'scan_status' => $f->scan_status,
            'parent_uuid' => $f->parent?->uuid, 'job_uuid' => $f->job?->uuid,
            'expires_at' => $f->expires_at?->toIso8601String(), 'created_at' => $f->created_at?->toIso8601String(),
            'preview_url' => in_array($f->family, ['image', 'pdf', 'audio', 'video', 'text'], true) ? "/api/v1/files/{$f->uuid}/preview" : null,
        ];
        if ($detail) {
            $m = $f->metadata;
            $out['metadata'] = $m ? ['summary' => $m->summary, 'field_count' => $m->field_count,
                'gps' => $m->gps_latitude !== null ? ['latitude' => (float) $m->gps_latitude, 'longitude' => (float) $m->gps_longitude] : null,
                'extracted_at' => $m->extracted_at?->toIso8601String()] : null;
            $out['versions'] = $f->versions()->with('versionFile')->get()->map(fn ($v) => ['version' => $v->version,
                'file_uuid' => $v->versionFile?->uuid, 'change' => $v->change_summary, 'created_at' => $v->created_at?->toIso8601String()]);
        }

        return $out;
    }

    public static function job(ProcessingJob $j, bool $detail = true): array
    {
        $tool = app(ToolRegistry::class)->find($j->tool_slug);
        $out = [
            'uuid' => $j->uuid, 'tool' => $j->tool_slug, 'tool_name' => $tool['name'] ?? $j->tool_slug, 'category' => $tool['category'] ?? null,
            'status' => $j->status, 'progress' => (int) $j->progress, 'source' => $j->source, 'batch_uuid' => $j->batch?->uuid,
            'params' => $j->params ?? (object) [],
            'error' => $j->status === 'failed' ? ['code' => $j->error_code, 'message' => $j->error_message] : null,
            'warnings' => $j->warnings ?? [], 'credits_charged' => (int) $j->credits_charged, 'duration_ms' => $j->duration_ms,
            'created_at' => $j->created_at?->toIso8601String(), 'started_at' => $j->started_at?->toIso8601String(),
            'finished_at' => $j->finished_at?->toIso8601String(),
            'inputs' => $j->inputs->map(fn ($f) => self::file($f))->values(),
        ];
        if ($detail) {
            $out['result'] = $j->result_data;
            $out['outputs'] = $j->outputs()->get()->map(fn ($f) => self::file($f))->values();
            $out['steps'] = $j->steps->map(fn ($s) => ['name' => $s->name, 'status' => $s->status, 'message' => $s->message,
                'started_at' => $s->started_at?->toIso8601String(), 'finished_at' => $s->finished_at?->toIso8601String()])->values();
        }

        return $out;
    }

    public static function batch(ProcessingBatch $b, bool $withJobs = true): array
    {
        $tool = app(ToolRegistry::class)->find($b->tool_slug);
        $done = $b->completed_jobs + $b->failed_jobs + $b->jobs()->where('status', 'cancelled')->count();

        return [
            'uuid' => $b->uuid, 'tool' => $b->tool_slug, 'tool_name' => $tool['name'] ?? $b->tool_slug, 'status' => $b->status,
            'total_jobs' => $b->total_jobs, 'completed_jobs' => $b->completed_jobs, 'failed_jobs' => $b->failed_jobs,
            'progress' => $b->total_jobs ? (int) round($done / $b->total_jobs * 100) : 0,
            'created_at' => $b->created_at?->toIso8601String(), 'finished_at' => $b->finished_at?->toIso8601String(),
            'jobs' => $withJobs ? $b->jobs()->with('inputs', 'steps')->get()->map(fn ($j) => self::job($j))->values() : null,
        ];
    }

    public static function plan(Plan $p): array
    {
        $prices = ['USD' => null];
        foreach ($p->prices ?? [] as $cur => $v) {
            $prices[$cur] = ['monthly' => $v['monthly'] / 100, 'yearly' => $v['yearly'] / 100];
        }
        $prices[$p->currency] = ['monthly' => $p->price_monthly_minor / 100, 'yearly' => $p->price_yearly_minor / 100];

        return ['slug' => $p->slug, 'name' => $p->name, 'description' => $p->description, 'tier' => $p->tier,
            'price_monthly' => $p->price_monthly_minor / 100, 'price_yearly' => $p->price_yearly_minor / 100, 'currency' => $p->currency,
            'prices' => array_filter($prices), 'limits' => $p->limits, 'features' => $p->features];
    }

    public static function user(User $u): array
    {
        $plans = app(PlanService::class);
        $plan = $plans->planFor($u);
        $org = $u->currentOrganisation;

        return [
            'id' => $u->id, 'name' => $u->name, 'email' => $u->email, 'role' => $u->role, 'is_admin' => $u->isAdmin(), 'is_staff' => $u->isStaff(),
            'email_verified' => $u->hasVerifiedEmail(), 'two_factor_enabled' => $u->hasTwoFactor(),
            'locale' => $u->locale, 'timezone' => $u->timezone, 'created_at' => $u->created_at?->toIso8601String(),
            'plan' => ['slug' => $plan->slug, 'name' => $plan->name, 'limits' => $plan->limits, 'features' => $plan->features],
            'subscription_status' => $plans->subscriptionFor($u)?->status,
            'credits_balance' => app(CreditService::class)->balance($u),
            'current_organisation' => $org ? ['uuid' => $org->uuid, 'name' => $org->name, 'role' => $u->roleIn($org)] : null,
            'organisations' => $u->organisations()->get()->map(fn ($o) => ['uuid' => $o->uuid, 'name' => $o->name, 'role' => $o->pivot->role])->values(),
        ];
    }

    public static function paginated($paginator, callable $map): array
    {
        return ['data' => collect($paginator->items())->map($map)->values(),
            'meta' => ['current_page' => $paginator->currentPage(), 'last_page' => $paginator->lastPage(),
                'per_page' => $paginator->perPage(), 'total' => $paginator->total()]];
    }
}
