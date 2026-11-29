<?php

namespace App\Http\Controllers\Api\V1;

use App\Exceptions\ApiException;
use App\Http\Controllers\Controller;
use App\Http\Present;
use App\Models\ProcessingBatch;
use App\Services\DownloadService;
use App\Services\JobService;
use App\Support\ZipBuilder;
use Illuminate\Http\Request;

class BatchController extends Controller
{
    public function store(Request $request, JobService $jobs)
    {
        $data = $request->validate(['tool' => ['required', 'string'], 'files' => ['required', 'array', 'min:1', 'max:500'],
            'files.*' => ['uuid'], 'params' => ['nullable', 'array']]);
        $batch = $jobs->createBatch($request->user(), $data['tool'], JobController::resolveFiles($request, $data['files']), $data['params'] ?? []);

        return response()->json(['data' => Present::batch($batch)], 202);
    }

    public function index(Request $request)
    {
        return response()->json(Present::paginated(ProcessingBatch::where('user_id', $request->user()->id)->latest('id')->paginate(20),
            fn ($b) => Present::batch($b, false)));
    }

    public function show(Request $request, string $uuid)
    {
        return response()->json(['data' => Present::batch($this->find($request, $uuid))]);
    }

    public function retryFailed(Request $request, string $uuid, JobService $jobs)
    {
        $batch = $this->find($request, $uuid);
        $retried = 0;
        foreach ($batch->jobs()->where('status', 'failed')->get() as $job) {
            try {
                $jobs->retry($job, (array) $request->input('params', []));
                $retried++;
            } catch (ApiException) {
                // e.g. incompatible file or expired input: leave as failed with its original explanation
            }
        }
        $batch->refreshCounters();

        return response()->json(['data' => Present::batch($batch->fresh()), 'retried' => $retried]);
    }

    public function cancel(Request $request, string $uuid)
    {
        $batch = $this->find($request, $uuid);
        $batch->jobs()->whereIn('status', ['pending', 'queued'])->update(['status' => 'cancelled', 'finished_at' => now()]);
        $batch->refreshCounters();

        return response()->json(['data' => Present::batch($batch->fresh())]);
    }

    public function download(Request $request, string $uuid, DownloadService $downloads)
    {
        $batch = $this->find($request, $uuid);
        $jobs = $batch->jobs()->with('outputs', 'inputs')->get();
        $files = $jobs->flatMap(fn ($j) => $j->outputs->where('kind', 'result'))->all();
        if (! $files) {
            throw new ApiException('No results are available yet.', 'not_found', 404);
        }
        $report = "file,status,error,outputs\n".$jobs->map(fn ($j) => implode(',', array_map(fn ($v) => '"'.str_replace('"', '""', (string) $v).'"', [
            $j->inputs->first()?->original_name, $j->status, $j->error_message, $j->outputs->pluck('original_name')->implode(' | ')])))->implode("\n");
        $zip = ZipBuilder::build($request->user(), $files, "batch-{$batch->tool_slug}.zip", now()->addDay(), ['report.csv' => $report]);

        return response()->json($downloads->link($zip));
    }

    private function find(Request $request, string $uuid): ProcessingBatch
    {
        return ProcessingBatch::where('uuid', $uuid)->where('user_id', $request->user()->id)->first()
            ?? throw new ApiException('Batch not found.', 'not_found', 404);
    }
}
