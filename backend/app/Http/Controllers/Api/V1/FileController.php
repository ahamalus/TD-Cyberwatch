<?php

namespace App\Http\Controllers\Api\V1;

use App\Exceptions\ApiException;
use App\Http\Controllers\Controller;
use App\Http\Present;
use App\Models\StoredFile;
use App\Services\AuditLogger;
use App\Services\DownloadService;
use App\Services\FileIngestService;
use Illuminate\Http\Request;

class FileController extends Controller
{
    public function store(Request $request, FileIngestService $ingest)
    {
        $request->validate(['file' => ['required', 'file']]);
        $file = $ingest->ingest($request->file('file'), $request->user());

        return response()->json(['data' => Present::file($file)], 201);
    }

    public function index(Request $request)
    {
        $q = StoredFile::visibleTo($request->user())->with('parent', 'job')->whereIn('kind', ['upload', 'result']);
        if ($request->filled('kind')) {
            $q->where('kind', $request->kind);
        }
        if ($request->filled('format')) {
            $q->where('detected_format', $request->format);
        }
        if ($request->filled('q')) {
            $q->where('original_name', 'like', '%'.addcslashes($request->q, '%_\\').'%');
        }

        return response()->json(Present::paginated($q->latest('id')->paginate(min((int) $request->input('per_page', 25), 100)),
            fn ($f) => Present::file($f)));
    }

    public function show(Request $request, string $uuid)
    {
        return response()->json(['data' => Present::file($this->find($request, $uuid), true)]);
    }

    public function destroy(Request $request, string $uuid, FileIngestService $ingest)
    {
        $file = $this->find($request, $uuid);
        $this->authorizeOwner($request, $file);
        $ingest->purge($file);
        AuditLogger::log('file.deleted', $file);

        return response()->noContent();
    }

    public function downloadLink(Request $request, string $uuid, DownloadService $downloads)
    {
        $file = $this->find($request, $uuid);

        return response()->json($downloads->link($file));
    }

    /** Inline, same-origin stream for viewers (pdf.js, <img>, <video>). Strict headers prevent content sniffing/execution. */
    public function preview(Request $request, string $uuid)
    {
        $file = $this->find($request, $uuid);
        if (! in_array($file->family, ['image', 'pdf', 'audio', 'video', 'text'], true) || $file->detected_format === 'svg') {
            throw new ApiException('This file type cannot be previewed.', 'unsupported_format', 415);
        }
        $path = $file->absolutePath();
        abort_unless(is_file($path), 404);
        $mime = $file->detected_format === 'html' ? 'text/plain' : $file->mime;

        return response()->file($path, [
            'Content-Type' => $mime,
            'Content-Disposition' => 'inline; filename="preview"',
            'X-Content-Type-Options' => 'nosniff',
            'Content-Security-Policy' => "default-src 'none'; sandbox",
            'Cache-Control' => 'private, max-age=300',
        ]);
    }

    private function find(Request $request, string $uuid): StoredFile
    {
        $file = StoredFile::visibleTo($request->user())->where('uuid', $uuid)->first();
        if (! $file) {
            throw new ApiException('File not found.', 'not_found', 404);
        }

        return $file;
    }

    private function authorizeOwner(Request $request, StoredFile $file): void
    {
        $user = $request->user();
        if ($file->user_id === $user->id) {
            return;
        }
        $role = $file->organisation_id ? $user->organisations()->where('organisations.id', $file->organisation_id)->first()?->pivot->role : null;
        if (! in_array($role, ['owner', 'admin'], true)) {
            throw new ApiException('Only the file owner or an organisation admin can delete this file.', 'forbidden', 403);
        }
    }
}
