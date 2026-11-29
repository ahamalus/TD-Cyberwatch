<?php

namespace App\Services;

use App\Exceptions\ApiException;
use App\Models\Plan;
use App\Models\ProcessingJob;
use App\Models\Subscription;
use App\Models\User;

class PlanService
{
    public function subscriptionFor(User $user): ?Subscription
    {
        $orgId = $user->current_organisation_id;

        return Subscription::with('plan')
            ->where(fn ($q) => $orgId ? $q->where('organisation_id', $orgId) : $q->where('user_id', $user->id)->whereNull('organisation_id'))
            ->whereIn('status', ['active', 'trialing', 'past_due'])
            ->latest('id')->get()->first(fn ($s) => $s->isActive());
    }

    public function planFor(User $user): Plan
    {
        return $this->subscriptionFor($user)?->plan ?? $this->freePlan();
    }

    public function freePlan(): Plan
    {
        return Plan::where('slug', 'free')->first() ?? new Plan([
            'slug' => 'free', 'name' => 'Free', 'tier' => 0, 'currency' => 'USD', 'features' => [],
            'limits' => ['max_file_mb' => 25, 'daily_jobs' => 25, 'monthly_credits' => 100, 'batch_size' => 1,
                'api_requests_per_minute' => 10, 'retention_hours' => 2, 'storage_mb' => 500, 'seats' => 1],
        ]);
    }

    public function maxUploadBytes(User $user, bool $sandbox = false): int
    {
        if ($sandbox) {
            return 2 * 1024 * 1024;
        }
        $mb = min((int) $this->planFor($user)->limit('max_file_mb', 25), (int) config('metastudio.uploads.absolute_max_mb'));

        return $mb * 1024 * 1024;
    }

    public function jobsToday(User $user): int
    {
        return ProcessingJob::where('user_id', $user->id)->where('created_at', '>=', now()->startOfDay())
            ->whereNotIn('status', ['cancelled'])->where('tool_slug', 'not like', 'internal:%')->count();
    }

    /** Enforce plan access, daily job quota and credit balance before a job is created. */
    public function authorise(User $user, array $tool, int $jobCount = 1, bool $sandbox = false): void
    {
        $plan = $this->planFor($user);
        if (! ToolRegistry::planAllows($plan->slug, $tool['plan'])) {
            throw new ApiException("{$tool['name']} requires the ".ucfirst($tool['plan']).' plan or higher.', 'plan_required', 403,
                ['required_plan' => $tool['plan']]);
        }
        if ($tool['ai'] && ! app(AiProviderService::class)->isConfigured()) {
            throw new ApiException('AI features are not configured on this deployment.', 'tool_unavailable', 503);
        }
        $daily = (int) $plan->limit('daily_jobs', 25);
        if ($daily > 0 && $this->jobsToday($user) + $jobCount > $daily) {
            throw new ApiException("Daily processing limit reached ({$daily} jobs on the {$plan->name} plan).", 'quota_exceeded', 429);
        }
        if (! $sandbox) {
            $needed = $tool['credits'] * $jobCount;
            $balance = app(CreditService::class)->balance($user);
            if ($needed > 0 && $balance < $needed) {
                throw new ApiException("Not enough processing credits ({$balance} available, {$needed} needed).", 'quota_exceeded', 429,
                    ['credits_balance' => $balance, 'credits_needed' => $needed]);
            }
        }
    }

    public function queueFor(User $user): string
    {
        return config('metastudio.queues.by_plan')[$this->planFor($user)->slug] ?? 'default';
    }

    public function retentionHours(User $user): int
    {
        return (int) $this->planFor($user)->limit('retention_hours', config('metastudio.retention.default_hours'));
    }
}
