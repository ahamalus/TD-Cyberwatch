<?php

namespace App\Http\Controllers\Api\V1\Admin;

use App\Exceptions\ApiException;
use App\Http\Controllers\Api\V1\SupportController;
use App\Http\Controllers\Controller;
use App\Http\Present;
use App\Models\AiProvider;
use App\Models\Announcement;
use App\Models\ApiRequest;
use App\Models\AuditLog;
use App\Models\Organisation;
use App\Models\Payment;
use App\Models\Plan;
use App\Models\ProcessingJob;
use App\Models\ProcessingTool;
use App\Models\StoredFile;
use App\Models\Subscription;
use App\Models\SupportTicket;
use App\Models\SystemSetting;
use App\Models\UsageRecord;
use App\Models\User;
use App\Services\AuditLogger;
use App\Services\Billing\BillingService;
use App\Services\CreditService;
use App\Services\JobService;
use App\Services\ProcessingClient;
use App\Services\ToolRegistry;
use Illuminate\Http\Request;
use Illuminate\Support\Carbon;
use Illuminate\Support\Facades\Cache;
use Illuminate\Support\Facades\DB;

class AdminController extends Controller
{
    private function range(Request $r): array
    {
        $from = $r->filled('from') ? Carbon::parse($r->from)->startOfDay() : now()->subDays(29)->startOfDay();
        $to = $r->filled('to') ? Carbon::parse($r->to)->endOfDay() : now()->endOfDay();
        if ($from->diffInDays($to) > 366) {
            throw new ApiException('Date range may not exceed one year.', 'validation_failed', 422);
        }

        return [$from, $to];
    }

    public function stats(Request $request)
    {
        [$from, $to] = $this->range($request);
        $jobs = ProcessingJob::whereBetween('created_at', [$from, $to])->where('tool_slug', 'not like', 'internal:%');
        $byDay = (clone $jobs)->selectRaw('DATE(created_at) as d, count(*) as jobs, sum(case when status = \'failed\' then 1 else 0 end) as failed')
            ->groupBy('d')->get()->keyBy('d');
        $signups = User::whereBetween('created_at', [$from, $to])->selectRaw('DATE(created_at) as d, count(*) as c')->groupBy('d')->pluck('c', 'd');
        $series = [];
        for ($d = $from->copy(); $d <= $to; $d->addDay()) {
            $k = $d->toDateString();
            $series[] = ['date' => $k, 'jobs' => (int) ($byDay[$k]->jobs ?? 0), 'failed' => (int) ($byDay[$k]->failed ?? 0), 'signups' => (int) ($signups[$k] ?? 0)];
        }
        $durations = (clone $jobs)->where('status', 'completed')->whereNotNull('duration_ms')->orderBy('duration_ms')->pluck('duration_ms');
        $p95 = $durations->isEmpty() ? null : $durations[(int) floor(0.95 * ($durations->count() - 1))];

        return response()->json([
            'range' => ['from' => $from->toDateString(), 'to' => $to->toDateString()],
            'totals' => [
                'users' => User::count(),
                'active_users_30d' => ProcessingJob::where('created_at', '>=', now()->subDays(30))->distinct('user_id')->count('user_id'),
                'jobs_today' => ProcessingJob::where('created_at', '>=', now()->startOfDay())->where('tool_slug', 'not like', 'internal:%')->count(),
                'jobs_month' => ProcessingJob::where('created_at', '>=', now()->startOfMonth())->where('tool_slug', 'not like', 'internal:%')->count(),
                'jobs_in_range' => (clone $jobs)->count(),
                'storage_bytes' => (int) StoredFile::sum('size'),
                'failed_jobs_7d' => ProcessingJob::where('status', 'failed')->where('created_at', '>=', now()->subDays(7))->count(),
                'revenue_by_currency' => Payment::where('status', 'succeeded')->whereBetween('paid_at', [$from, $to])
                    ->selectRaw('currency, sum(amount_minor) as total')->groupBy('currency')->get()->mapWithKeys(fn ($r) => [$r->currency => $r->total / 100]),
            ],
            'series' => $series,
            'top_tools' => UsageRecord::whereBetween('usage_date', [$from->toDateString(), $to->toDateString()])
                ->selectRaw('tool_slug as tool, count(*) as count')->groupBy('tool_slug')->orderByDesc('count')->limit(10)->get(),
            'formats' => UsageRecord::whereBetween('usage_date', [$from->toDateString(), $to->toDateString()])->whereNotNull('file_format')
                ->selectRaw('file_format as format, count(*) as count')->groupBy('file_format')->orderByDesc('count')->limit(12)->get(),
            'plans' => Subscription::whereIn('status', ['active', 'trialing', 'past_due'])->join('plans', 'plans.id', '=', 'subscriptions.plan_id')
                ->selectRaw('plans.slug as plan, count(*) as count')->groupBy('plans.slug')->get(),
            'performance' => ['avg_duration_ms' => $durations->isEmpty() ? null : (int) $durations->avg(), 'p95_duration_ms' => $p95,
                'success_rate' => ($t = (clone $jobs)->whereIn('status', ['completed', 'failed'])->count()) ? round((clone $jobs)->where('status', 'completed')->count() / $t * 100, 1) : null],
            'api' => ['requests_7d' => ApiRequest::where('created_at', '>=', now()->subDays(7))->count(),
                'errors_7d' => ApiRequest::where('created_at', '>=', now()->subDays(7))->where('status', '>=', 400)->count()],
        ]);
    }

    public function users(Request $request)
    {
        $q = User::query()->withTrashed();
        if ($request->filled('q')) {
            $term = '%'.addcslashes($request->q, '%_\\').'%';
            $q->where(fn ($w) => $w->where('email', 'like', $term)->orWhere('name', 'like', $term));
        }
        foreach (['role', 'status'] as $f) {
            if ($request->filled($f)) {
                $q->where($f, $request->input($f));
            }
        }
        $credits = app(CreditService::class);

        return response()->json(Present::paginated($q->latest('id')->paginate(25), fn ($u) => [
            'id' => $u->id, 'name' => $u->name, 'email' => $u->email, 'role' => $u->role, 'status' => $u->status,
            'email_verified' => $u->hasVerifiedEmail(), 'two_factor' => $u->hasTwoFactor(), 'plan' => app(\App\Services\PlanService::class)->planFor($u)->slug,
            'credits' => $credits->balance($u), 'jobs' => $u->jobs()->count(), 'last_login_at' => $u->last_login_at, 'created_at' => $u->created_at,
        ]));
    }

    public function updateUser(Request $request, int $id, CreditService $credits, BillingService $billing)
    {
        $user = User::withTrashed()->findOrFail($id);
        $d = $request->validate(['role' => ['nullable', 'in:'.implode(',', User::ROLES)], 'status' => ['nullable', 'in:active,suspended'],
            'plan' => ['nullable', 'exists:plans,slug'], 'credits_adjustment' => ['nullable', 'integer', 'between:-1000000,1000000'], 'note' => ['nullable', 'string', 'max:255']]);
        $actor = $request->user();
        if (isset($d['role']) && $d['role'] !== $user->role) {
            if ($actor->role !== 'super_admin' && in_array('super_admin', [$d['role'], $user->role], true)) {
                throw new ApiException('Only a super admin can grant or revoke super admin.', 'forbidden', 403);
            }
            if ($user->id === $actor->id) {
                throw new ApiException('You cannot change your own role.', 'forbidden', 403);
            }
            $user->role = $d['role'];
        }
        if (isset($d['status'])) {
            $user->status = $d['status'];
            if ($d['status'] === 'suspended') {
                DB::table('sessions')->where('user_id', $user->id)->delete();
            }
        }
        $user->save();
        if (! empty($d['plan'])) {
            $billing->activate($user, Plan::where('slug', $d['plan'])->first(), 'monthly', 'admin', null, null);
        }
        if (! empty($d['credits_adjustment'])) {
            $credits->apply($user, (int) $d['credits_adjustment'], 'admin_adjustment', ['note' => $d['note'] ?? 'Adjusted by '.$actor->email]);
        }
        AuditLogger::log('admin.user_updated', $user, array_filter($d, fn ($v) => $v !== null));

        return response()->json(['message' => 'User updated.']);
    }

    public function organisations()
    {
        return response()->json(Present::paginated(Organisation::withCount('members')->with('owner:id,email')->latest('id')->paginate(25),
            fn ($o) => ['uuid' => $o->uuid, 'name' => $o->name, 'owner' => $o->owner?->email, 'members' => $o->members_count, 'created_at' => $o->created_at]));
    }

    public function jobs(Request $request)
    {
        $q = ProcessingJob::with('user:id,email', 'inputs')->where('tool_slug', 'not like', 'internal:%');
        foreach (['status', 'tool_slug' => 'tool'] as $col => $param) {
            $col = is_int($col) ? $param : $col;
            if ($request->filled($param)) {
                $q->where($col, $request->input($param));
            }
        }

        return response()->json(Present::paginated($q->latest('id')->paginate(50), fn ($j) => Present::job($j, false) + ['user' => $j->user?->email,
            'operation' => $j->operation, 'attempts' => $j->attempts, 'queue' => $j->queue]));
    }

    public function retryJob(string $uuid, JobService $jobs)
    {
        $job = ProcessingJob::where('uuid', $uuid)->firstOrFail();
        $new = $jobs->retry($job);
        AuditLogger::log('admin.job_retried', $job);

        return response()->json(['data' => Present::job($new)]);
    }

    public function queue(ProcessingClient $client)
    {
        return response()->json([
            'queues' => collect(['high', 'default', 'low'])->mapWithKeys(fn ($q) => [$q => ['pending' => DB::table('jobs')->where('queue', $q)->count()]]),
            'failed_jobs' => DB::table('failed_jobs')->count(),
            'recent_failures' => DB::table('failed_jobs')->latest('id')->limit(10)->get(['uuid', 'queue', 'failed_at'])->map(fn ($r) => (array) $r),
            'jobs_by_status' => ProcessingJob::where('created_at', '>=', now()->subDay())->selectRaw('status, count(*) as c')->groupBy('status')->pluck('c', 'status'),
            'processing_service' => $client->health(),
        ]);
    }

    public function tools(ToolRegistry $registry)
    {
        return response()->json(['data' => array_values(array_map(fn ($t) => ['slug' => $t['slug'], 'name' => $t['name'], 'category' => $t['category'],
            'operation' => $t['operation'], 'plan' => $t['plan'], 'min_plan' => $t['plan'], 'credits' => $t['credits'], 'credit_cost' => $t['credits'], 'enabled' => $t['enabled']], $registry->all()))]);
    }

    public function updateTool(Request $request, string $slug)
    {
        abort_unless(config("tools.tools.$slug"), 404);
        $d = $request->validate(['enabled' => ['nullable', 'boolean'], 'min_plan' => ['nullable', 'in:free,starter,professional,business,enterprise'],
            'credit_cost' => ['nullable', 'integer', 'min:0', 'max:1000']]);
        ProcessingTool::updateOrCreate(['slug' => $slug], array_filter($d, fn ($v) => $v !== null));
        Cache::forget('tool-overrides');
        AuditLogger::log('admin.tool_updated', null, ['tool' => $slug] + $d);

        return response()->json(['message' => 'Tool updated.']);
    }

    public function plans()
    {
        return response()->json(['data' => Plan::orderBy('tier')->get()->map(fn ($p) => Present::plan($p) + ['is_public' => $p->is_public, 'is_active' => $p->is_active,
            'subscribers' => Subscription::where('plan_id', $p->id)->whereIn('status', ['active', 'trialing', 'past_due'])->count()])]);
    }

    public function updatePlan(Request $request, string $slug)
    {
        $plan = Plan::where('slug', $slug)->firstOrFail();
        $d = $request->validate(['name' => ['nullable', 'string', 'max:60'], 'description' => ['nullable', 'string', 'max:500'],
            'price_monthly' => ['nullable', 'numeric', 'min:0'], 'price_yearly' => ['nullable', 'numeric', 'min:0'],
            'limits' => ['nullable', 'array'], 'limits.*' => ['integer', 'min:0'], 'features' => ['nullable', 'array'],
            'is_public' => ['nullable', 'boolean'], 'is_active' => ['nullable', 'boolean'], 'gateway_plan_codes' => ['nullable', 'array']]);
        $plan->fill(array_filter(['name' => $d['name'] ?? null, 'description' => $d['description'] ?? null, 'features' => $d['features'] ?? null,
            'is_public' => $d['is_public'] ?? null, 'is_active' => $d['is_active'] ?? null, 'gateway_plan_codes' => $d['gateway_plan_codes'] ?? null], fn ($v) => $v !== null));
        if (isset($d['price_monthly'])) {
            $plan->price_monthly_minor = (int) round($d['price_monthly'] * 100);
        }
        if (isset($d['price_yearly'])) {
            $plan->price_yearly_minor = (int) round($d['price_yearly'] * 100);
        }
        if (isset($d['limits'])) {
            $plan->limits = array_merge($plan->limits, $d['limits']);
        }
        $plan->save();
        AuditLogger::log('admin.plan_updated', $plan, $d);

        return response()->json(['data' => Present::plan($plan)]);
    }

    public const SETTINGS = ['registration_open' => 'boolean', 'maintenance_message' => 'string', 'default_retention_hours' => 'integer',
        'support_email' => 'string', 'require_email_verification' => 'boolean'];

    public function settings()
    {
        return response()->json(['data' => collect(self::SETTINGS)->mapWithKeys(fn ($t, $k) => [$k => SystemSetting::get($k)])]);
    }

    public function updateSettings(Request $request)
    {
        $rules = collect(self::SETTINGS)->mapWithKeys(fn ($t, $k) => [$k => ['nullable', $t === 'string' ? 'string' : $t, $t === 'string' ? 'max:500' : 'min:0']])->all();
        $d = $request->validate($rules);
        foreach ($d as $k => $v) {
            SystemSetting::put($k, $v);
        }
        AuditLogger::log('admin.settings_updated', null, $d);

        return $this->settings();
    }

    public function aiProviders()
    {
        return response()->json(['data' => AiProvider::all()->map(fn ($p) => $p->only(['id', 'name', 'driver', 'model', 'base_url', 'effort', 'is_default', 'active', 'zero_retention', 'created_at'])
            + ['enabled' => $p->active, 'has_api_key' => (bool) $p->getRawOriginal('api_key')])]);
    }

    public function saveAiProvider(Request $request, ?int $id = null)
    {
        $d = $request->validate(['name' => ['required', 'string', 'max:80'], 'driver' => ['required', 'in:anthropic,openai_compatible'],
            'model' => ['required', 'string', 'max:120'], 'api_key' => ['nullable', 'string', 'max:500'], 'base_url' => ['nullable', 'url', 'max:255'],
            'effort' => ['nullable', 'in:low,medium,high,xhigh,max'], 'is_default' => ['boolean'], 'active' => ['boolean'], 'enabled' => ['boolean'], 'zero_retention' => ['boolean']]);
        if (array_key_exists('enabled', $d)) {
            $d['active'] = $d['enabled'];
            unset($d['enabled']);
        }
        if (empty($d['base_url'])) {
            unset($d['base_url']);
        }
        $p = $id ? AiProvider::findOrFail($id) : new AiProvider;
        if (empty($d['api_key'])) {
            unset($d['api_key']); // write-only: blank keeps the existing key
        }
        $p->fill($d)->save();
        if ($p->is_default) {
            AiProvider::where('id', '!=', $p->id)->update(['is_default' => false]);
        }
        AuditLogger::log('admin.ai_provider_saved', $p, ['driver' => $p->driver, 'model' => $p->model]);

        return response()->json(['data' => $p->only(['id', 'name', 'driver', 'model', 'is_default', 'active'])], $id ? 200 : 201);
    }

    public function deleteAiProvider(int $id)
    {
        AiProvider::findOrFail($id)->delete();
        AuditLogger::log('admin.ai_provider_deleted', null, ['id' => $id]);

        return response()->noContent();
    }

    public function auditLogs(Request $request)
    {
        $q = AuditLog::with('user:id,email');
        if ($request->filled('action')) {
            $q->where('action', 'like', addcslashes($request->action, '%_\\').'%');
        }
        if ($request->filled('user')) {
            $q->whereHas('user', fn ($w) => $w->where('email', $request->user));
        }

        return response()->json(Present::paginated($q->latest('id')->paginate(50), fn ($l) => ['id' => $l->id, 'action' => $l->action,
            'user' => $l->user?->email, 'subject_type' => $l->subject_type, 'subject_id' => $l->subject_id, 'ip' => $l->ip, 'context' => $l->context, 'created_at' => $l->created_at]));
    }

    public function payments()
    {
        return response()->json(Present::paginated(Payment::with('user:id,email')->latest('id')->paginate(50), fn ($p) => ['uuid' => $p->uuid,
            'user' => $p->user?->email, 'reference' => $p->reference, 'gateway' => $p->gateway, 'amount' => $p->amount_minor / 100,
            'currency' => $p->currency, 'status' => $p->status, 'purpose' => $p->purpose, 'paid_at' => $p->paid_at, 'created_at' => $p->created_at]));
    }

    public function announcements()
    {
        return response()->json(['data' => Announcement::latest('id')->get()]);
    }

    public function saveAnnouncement(Request $request, ?int $id = null)
    {
        $d = $request->validate(['title' => ['required', 'string', 'max:200'], 'body' => ['required', 'string', 'max:2000'],
            'level' => ['required', 'in:info,warning,success'], 'active' => ['boolean'], 'starts_at' => ['nullable', 'date'], 'ends_at' => ['nullable', 'date']]);
        $d['title'] = strip_tags($d['title']);
        $d['body'] = strip_tags($d['body']);
        $a = $id ? tap(Announcement::findOrFail($id))->update($d) : Announcement::create($d);

        return response()->json(['data' => $a], $id ? 200 : 201);
    }

    public function deleteAnnouncement(int $id)
    {
        Announcement::findOrFail($id)->delete();

        return response()->noContent();
    }

    public function tickets(Request $request)
    {
        $q = SupportTicket::with('user:id,name,email');
        if ($request->filled('status')) {
            $q->where('status', $request->status);
        }

        return response()->json(Present::paginated($q->latest('updated_at')->paginate(50), fn ($t) => ['uuid' => $t->uuid, 'subject' => $t->subject,
            'category' => $t->category, 'status' => $t->status, 'priority' => $t->priority, 'user' => $t->user?->email, 'updated_at' => $t->updated_at]));
    }

    public function ticket(string $uuid)
    {
        return response()->json(['data' => SupportController::presentTicket(SupportTicket::where('uuid', $uuid)->firstOrFail())]);
    }

    public function updateTicket(Request $request, string $uuid)
    {
        $t = SupportTicket::where('uuid', $uuid)->firstOrFail();
        $t->update($request->validate(['status' => ['nullable', 'in:open,awaiting_reply,resolved,closed'], 'priority' => ['nullable', 'in:low,normal,high,urgent']]));

        return response()->json(['data' => SupportController::presentTicket($t)]);
    }

    public function replyTicket(Request $request, string $uuid)
    {
        $t = SupportTicket::where('uuid', $uuid)->firstOrFail();
        $d = $request->validate(['body' => ['required', 'string', 'max:10000']]);
        $t->messages()->create(['user_id' => $request->user()->id, 'body' => strip_tags($d['body']), 'is_staff' => true]);
        $t->update(['status' => 'awaiting_reply', 'assigned_to' => $t->assigned_to ?? $request->user()->id]);

        return response()->json(['data' => SupportController::presentTicket($t->fresh())]);
    }
}
