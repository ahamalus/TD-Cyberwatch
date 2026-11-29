<?php

namespace App\Services;

use App\Exceptions\ApiException;
use App\Models\FileHash;
use App\Models\StoredFile;
use App\Models\User;
use App\Support\FileTypeDetector;
use App\Support\Filename;
use Illuminate\Http\UploadedFile;
use Illuminate\Support\Str;

/**
 * Secure upload pipeline: size limit → content-type detection → executable rejection → malware scan →
 * SHA-256 → move into the private shared volume under an unguessable path. Originals are never modified.
 */
class FileIngestService
{
    public function __construct(private PlanService $plans, private MalwareScanner $scanner) {}

    public function ingest(UploadedFile $upload, User $user, bool $sandbox = false, ?int $apiKeyId = null): StoredFile
    {
        if (! $upload->isValid()) {
            throw new ApiException('The upload did not complete. Please try again.', 'upload_failed', 422);
        }

        $this->assertSizeAllowed((int) $upload->getSize(), $user, $sandbox); // reject early on declared size

        return $this->ingestPath($upload->getRealPath(), $upload->getClientOriginalName(), $user, $sandbox, $apiKeyId);
    }

    /** Ensure a declared size is allowed before any bytes are accepted (used by chunked uploads). */
    public function assertSizeAllowed(int $size, User $user, bool $sandbox = false): void
    {
        $max = $this->plans->maxUploadBytes($user, $sandbox);
        if ($size > $max) {
            throw new ApiException('This file exceeds your plan\'s '.round($max / 1048576).' MB limit.', 'file_too_large', 413,
                ['max_bytes' => $max]);
        }
        if ($size <= 0) {
            throw new ApiException('The file is empty.', 'invalid_file', 422);
        }
    }

    /** The single secure ingest pipeline for a file already on local disk (multipart temp file or assembled chunks). */
    public function ingestPath(string $tmp, string $originalName, User $user, bool $sandbox = false, ?int $apiKeyId = null): StoredFile
    {
        $this->assertSizeAllowed((int) filesize($tmp), $user, $sandbox);

        $det = FileTypeDetector::detect($tmp);
        if ($det['family'] === 'executable' || in_array($det['format'], config('metastudio.uploads.blocked_formats'), true)) {
            throw new ApiException('Executable files and scripts cannot be uploaded.', 'unsupported_format', 415);
        }

        $scan = $this->scanner->scan($tmp);
        if ($scan['status'] === 'infected') {
            AuditLogger::log('file.malware_blocked', null, ['signature' => $scan['signature'], 'name' => $originalName], $user);
            throw new ApiException('This file was blocked because it contains malware ('.$scan['signature'].').', 'malware_detected', 422);
        }
        if ($scan['status'] === 'error' && config('metastudio.malware.fail_closed')) {
            throw new ApiException('Malware scanning is temporarily unavailable. Please try again later.', 'scanner_unavailable', 503);
        }

        $name = Filename::sanitize($originalName);
        $uuid = (string) Str::uuid();
        $ext = strtolower(pathinfo($name, PATHINFO_EXTENSION));
        $relative = 'uploads/'.now()->format('Y/m/d').'/'.$uuid.'/original'.($ext ? '.'.preg_replace('/[^a-z0-9]/', '', $ext) : '');
        $root = rtrim(config('metastudio.processing.storage_root'), '/');
        $dest = $root.'/'.$relative;
        if (! is_dir(dirname($dest))) {
            mkdir(dirname($dest), 0750, true);
        }
        $sha = hash_file('sha256', $tmp);
        if (! @rename($tmp, $dest) && ! @copy($tmp, $dest)) {
            throw new ApiException('The file could not be stored.', 'storage_error', 500);
        }
        @chmod($dest, 0640);

        $hours = $sandbox ? 1 : $this->plans->retentionHours($user);
        $file = StoredFile::create([
            'uuid' => $uuid,
            'user_id' => $user->id,
            'organisation_id' => $user->current_organisation_id,
            'kind' => 'upload',
            'original_name' => $name,
            'storage_path' => $relative,
            'size' => filesize($dest),
            'mime' => $det['mime'],
            'detected_format' => $det['format'],
            'family' => $det['family'],
            'extension' => $ext ?: null,
            'extension_mismatch' => FileTypeDetector::extensionMatches($det['format'], $name) === false,
            'sha256' => $sha,
            'scan_status' => $scan['status'],
            'expires_at' => now()->addHours($hours),
        ]);
        FileHash::create(['file_id' => $file->id, 'algorithm' => 'sha256', 'value' => $sha]);
        AuditLogger::log('file.uploaded', $file, ['size' => $file->size, 'format' => $det['format'], 'api_key_id' => $apiKeyId], $user);

        return $file;
    }

    /** Register a processing output (already written by the processing service inside the shared volume). */
    public function registerOutput(array $out, \App\Models\ProcessingJob $job, ?StoredFile $parent): StoredFile
    {
        $root = rtrim(config('metastudio.processing.storage_root'), '/');
        $real = realpath($root.'/'.$out['path']);
        if ($real === false || ! str_starts_with($real, realpath($root).'/')) {
            throw new \RuntimeException('Processing output escaped the storage root.');
        }

        return StoredFile::create([
            'user_id' => $job->user_id,
            'organisation_id' => $job->organisation_id,
            'parent_file_id' => $parent?->id,
            'processing_job_id' => $job->id,
            'kind' => in_array($out['role'] ?? 'result', ['thumbnail', 'preview'], true) ? $out['role'] : 'result',
            'original_name' => Filename::sanitize($out['name']),
            'storage_path' => $out['path'],
            'size' => (int) $out['size'],
            'mime' => $out['mime'],
            'detected_format' => $out['format'],
            'family' => FileTypeDetector::detect($real)['family'],
            'extension' => strtolower(pathinfo($out['name'], PATHINFO_EXTENSION)) ?: null,
            'sha256' => $out['sha256'],
            'scan_status' => 'not_scanned',
            'expires_at' => $job->expires_at,
        ]);
    }

    /** Securely remove a stored file from disk (overwrite small files, then unlink) and soft-delete the record. */
    public function purge(StoredFile $file): void
    {
        $path = $file->absolutePath();
        if (is_file($path)) {
            $size = filesize($path);
            if ($size !== false && $size <= 50 * 1024 * 1024) {
                // Best-effort overwrite; on SSD/copy-on-write storage rely on encrypted volumes (see SECURITY_ARCHITECTURE.md)
                $fh = @fopen($path, 'r+b');
                if ($fh) {
                    $left = $size;
                    while ($left > 0) {
                        $n = min($left, 1048576);
                        fwrite($fh, random_bytes($n));
                        $left -= $n;
                    }
                    fclose($fh);
                }
            }
            @unlink($path);
            $dir = dirname($path);
            if (is_dir($dir) && count(scandir($dir)) === 2) {
                @rmdir($dir);
            }
        }
        $file->delete();
    }
}
