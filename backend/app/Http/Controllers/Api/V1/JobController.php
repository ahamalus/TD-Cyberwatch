<?php

namespace App\Http\Controllers\Api\V1;

use App\Exceptions\ApiException;
use App\Http\Controllers\Controller;
use App\Http\Present;
use App\Models\ProcessingBatch;
use App\Models\ProcessingJob;
use App\Models\StoredFile;
use App\Services\DownloadService;
use App\Services\JobService;
use App\Support\ZipBuilder;
use Illuminate\Http\Request;

class JobController extends Controller
{
    public function store(Request $request, JobService $jobs)
    {
        $data = $request->validate(['tool' => ['required', 'string', 'max:80'], 'files' => ['required', 'array', 'min:1', 'max:500'],
            'files.*' => ['uuid'], 'params' => ['nullable', 'array']]);
        $files = self::resolveFiles($request, $data['files']);
        $job = $jobs->create($request->user(), $data['tool'], $files, $data['params'] ?? []);

        return response()->json(['data' => Present::job($job->load('inputs', 'steps'))], 202);
    }

    /** Resolve files the user may use, preserving the requested order. */
    public static function resolveFiles(Request $request, array $uuids): array
    {
        $found = StoredFile::visibleTo($request->user())->whereIn('uuid', $uuids)->get()->keyBy('uuid');
        $files = [];
        foreach ($uuids as $u) {
            $f = $found[$u] ?? throw new ApiException('One or more files were not found or have expired.', 'not_found', 404);
            $files[] = $f;
        }

        return $files;
    }

    public function index(Request $request)
    {
        $q = ProcessingJob::where('user_id', $request->user()->id)->where('tool_slug', 'not like', 'internal:%')->with('inputs', 'batch');
        if ($request->filled('tool')) {
            $q->where('tool_slug', $request->tool);
        }
        if ($request->filled('status')) {
            $q->where('status', $request->status);
        }

        return response()->json(Present::paginated($q->latest('id')->paginate(min((int) $request->input('per_page', 25), 100)),
            fn ($j) => Present::job($j, false)));
    }

    public function show(Request $request, string $uuid)
    {
        return response()->json(['data' => Present::job($this->find($request, $uuid)->load('inputs', 'steps', 'batch'))]);
    }

    public function cancel(Request $request, string $uuid, JobService $jobs)
    {
        $job = $this->find($request, $uuid);
        $jobs->cancel($job);

        return response()->json(['data' => Present::job($job->fresh()->load('inputs', 'steps'))]);
    }

    public function retry(Request $request, string $uuid, JobService $jobs)
    {
        $new = $jobs->retry($this->find($request, $uuid), (array) $request->input('params', []));

        return response()->json(['data' => Present::job($new->load('inputs', 'steps'))], 202);
    }

    public function downloadAll(Request $request, string $uuid, DownloadService $downloads)
    {
        $job = $this->find($request, $uuid);
        $outputs = $job->outputs()->get();
        if ($outputs->isEmpty()) {
            throw new ApiException('This job has no output files.', 'not_found', 404);
        }
        $zip = ZipBuilder::build($job->user, $outputs->all(), "{$job->tool_slug}-results.zip", $job->expires_at);

        return response()->json($downloads->link($zip));
    }

    private function find(Request $request, string $uuid): ProcessingJob
    {
        return ProcessingJob::where('uuid', $uuid)->where('user_id', $request->user()->id)->first()
            ?? throw new ApiException('Job not found.', 'not_found', 404);
    }
}
