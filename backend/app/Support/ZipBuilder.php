<?php

namespace App\Support;

use App\Models\StoredFile;
use App\Models\User;
use Illuminate\Support\Str;

final class ZipBuilder
{
    /** @param array<StoredFile> $files */
    public static function build(User $user, array $files, string $name, $expiresAt, array $extra = []): StoredFile
    {
        $root = rtrim(config('metastudio.processing.storage_root'), '/');
        $uuid = (string) Str::uuid();
        $rel = 'archives/'.now()->format('Y/m/d').'/'.$uuid.'.zip';
        @mkdir(dirname($root.'/'.$rel), 0750, true);
        $zip = new \ZipArchive;
        $zip->open($root.'/'.$rel, \ZipArchive::CREATE | \ZipArchive::OVERWRITE);
        $used = [];
        foreach ($files as $f) {
            $entry = Filename::sanitize($f->original_name);
            $base = $entry;
            for ($i = 1; isset($used[$entry]); $i++) {
                $entry = pathinfo($base, PATHINFO_FILENAME)."-$i.".pathinfo($base, PATHINFO_EXTENSION);
            }
            $used[$entry] = true;
            if (is_file($f->absolutePath())) {
                $zip->addFile($f->absolutePath(), $entry);
            }
        }
        foreach ($extra as $entry => $content) {
            $zip->addFromString($entry, $content);
        }
        $zip->close();

        return StoredFile::create(['uuid' => $uuid, 'user_id' => $user->id, 'organisation_id' => $user->current_organisation_id,
            'kind' => 'result', 'original_name' => Filename::sanitize($name), 'storage_path' => $rel, 'size' => filesize($root.'/'.$rel),
            'mime' => 'application/zip', 'detected_format' => 'zip', 'family' => 'archive', 'extension' => 'zip',
            'sha256' => hash_file('sha256', $root.'/'.$rel), 'scan_status' => 'not_scanned', 'expires_at' => $expiresAt ?? now()->addDay()]);
    }
}
