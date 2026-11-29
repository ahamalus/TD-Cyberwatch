<?php

namespace App\Http\Controllers\Api\V1;

use App\Http\Controllers\Controller;
use App\Models\StoredFile;
use App\Services\AuditLogger;

/** Serves signed, expiring download links. The signature is the authorisation (route uses the `signed` middleware). */
class DownloadController extends Controller
{
    public function __invoke(string $file)
    {
        $f = StoredFile::where('uuid', $file)->firstOrFail();
        $path = $f->absolutePath();
        abort_unless(is_file($path), 404);
        $f->increment('download_count');
        AuditLogger::log('file.downloaded', $f, [], $f->user);

        return response()->download($path, $f->original_name, [
            'Content-Type' => $f->mime ?: 'application/octet-stream',
            'X-Content-Type-Options' => 'nosniff',
            'Cache-Control' => 'private, no-store',
        ]);
    }
}
