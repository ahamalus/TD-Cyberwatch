<?php

namespace App\Http\Controllers\Api\V1;

use App\Http\Controllers\Controller;
use App\Models\Announcement;
use App\Models\Plan;
use App\Services\AiProviderService;
use App\Services\PlanService;
use App\Services\ProcessingClient;
use App\Services\ToolRegistry;
use Illuminate\Http\Request;

class ToolController extends Controller
{
    public function index(Request $request, ToolRegistry $registry, PlanService $plans)
    {
        $plan = $request->user() ? $plans->planFor($request->user()) : $plans->freePlan();
        $tools = array_values(array_map(fn ($t) => ToolRegistry::present($t), $registry->forPlan($plan)));

        return response()->json(['categories' => $registry->categories(), 'tools' => $tools]);
    }

    public function show(Request $request, string $slug, ToolRegistry $registry, PlanService $plans)
    {
        $tool = $registry->find($slug) ?? abort(404);
        $plan = $request->user() ? $plans->planFor($request->user()) : $plans->freePlan();

        return response()->json(['data' => ToolRegistry::present($tool) + ['allowed' => ToolRegistry::planAllows($plan->slug, $tool['plan'])]]);
    }

    public function plans()
    {
        return response()->json(['data' => Plan::where('is_public', true)->where('is_active', true)->orderBy('tier')->get()
            ->map(fn ($p) => \App\Http\Present::plan($p))]);
    }

    public function status(ProcessingClient $client, AiProviderService $ai)
    {
        $h = $client->health();

        return response()->json(['processing' => ['status' => $h['status'] ?? 'down', 'engines' => $h['engines'] ?? []],
            'ai_enabled' => $ai->isConfigured()]);
    }

    public function announcements()
    {
        return response()->json(['data' => Announcement::where('active', true)
            ->where(fn ($q) => $q->whereNull('starts_at')->orWhere('starts_at', '<=', now()))
            ->where(fn ($q) => $q->whereNull('ends_at')->orWhere('ends_at', '>=', now()))
            ->latest()->limit(5)->get(['title', 'body', 'level'])]);
    }
}
