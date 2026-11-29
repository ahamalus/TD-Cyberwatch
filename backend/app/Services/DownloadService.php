<?php

namespace App\Services;

use App\Models\StoredFile;
use Illuminate\Support\Facades\URL;

class DownloadService
{
    public function link(StoredFile $file, ?int $minutes = null): array
    {
        $expires = now()->addMinutes($minutes ?? (int) config('metastudio.retention.download_link_minutes'));

        return [
            'url' => URL::temporarySignedRoute('download', $expires, ['file' => $file->uuid], absolute: false),
            'expires_at' => $expires->toIso8601String(),
        ];
    }
}
