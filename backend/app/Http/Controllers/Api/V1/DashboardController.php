<?php

namespace App\Http\Controllers\Api\V1;

use App\Http\Controllers\Controller;
use App\Http\Present;
use App\Models\ProcessingJob;
use App\Models\StoredFile;
use App\Models\UsageRecord;
use App\Services\CreditService;
use App\Services\PlanService;
use Illuminate\Http\Request;

class DashboardController extends Controller
{
    public function __invoke(Request $request, PlanService $plans, CreditService $credits)
    {
        $u = $request->user();
        $plan = $plans->planFor($u);
        $credits->grantMonthly($u, (int) $plan->limit('monthly_credits', 0));
        $files = StoredFile::where('user_id', $u->id);

        return response()->json([
            'usage' => [
                'jobs_today' => $plans->jobsToday($u), 'daily_limit' => (int) $plan->limit('daily_jobs', 0),
                'credits_balance' => $credits->balance($u), 'monthly_credits' => (int) $plan->limit('monthly_credits', 0),
                'storage_bytes' => (int) (clone $files)->sum('size'), 'files_count' => (clone $files)->count(),
            ],
            'recent_jobs' => ProcessingJob::where('user_id', $u->id)->where('tool_slug', 'not like', 'internal:%')->with('inputs')
                ->latest('id')->limit(8)->get()->map(fn ($j) => Present::job($j, false)),
            'recent_files' => StoredFile::where('user_id', $u->id)->whereIn('kind', ['upload', 'result'])->latest('id')->limit(8)->get()
                ->map(fn ($f) => Present::file($f)),
            'top_tools' => UsageRecord::where('user_id', $u->id)->where('usage_date', '>=', now()->subDays(30))
                ->selectRaw('tool_slug as tool, count(*) as count')->groupBy('tool_slug')->orderByDesc('count')->limit(6)->get(),
        ]);
    }
}
