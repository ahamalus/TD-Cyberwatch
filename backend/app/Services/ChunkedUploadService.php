<?php

namespace App\Services;

use App\Exceptions\ApiException;
use App\Models\StoredFile;
use App\Models\User;
use Illuminate\Support\Facades\Cache;
use Illuminate\Support\Str;

/**
 * Resumable chunked uploads for large files.
 *
 * init → PUT chunks (any order, idempotent, retryable) → GET status to resume → complete.
 * Chunks are written to a private temp area; on completion they are streamed into one file and handed to
 * FileIngestService::ingestPath(), so assembled uploads pass exactly the same security pipeline as normal uploads.
 */
class ChunkedUploadService
{
    public const CHUNK_SIZE = 5 * 1024 * 1024; // below PHP's default post_max_size

    public const TTL_HOURS = 24;

    public function __construct(private FileIngestService $ingest) {}

    private function root(): string
    {
        return rtrim(config('metastudio.processing.storage_root'), '/').'/chunks';
    }

    private function key(string $id): string
    {
        return 'chunked-upload:'.$id;
    }

    public function init(User $user, string $name, int $size, bool $sandbox = false): array
    {
        $this->ingest->assertSizeAllowed($size, $user, $sandbox);
        $id = (string) Str::uuid();
        $total = (int) ceil($size / self::CHUNK_SIZE);
        $session = ['id' => $id, 'user_id' => $user->id, 'name' => mb_substr($name, 0, 255), 'size' => $size,
            'chunk_size' => self::CHUNK_SIZE, 'total_chunks' => $total, 'sandbox' => $sandbox, 'created_at' => now()->toIso8601String()];
        Cache::put($this->key($id), $session, now()->addHours(self::TTL_HOURS));
        @mkdir($this->root().'/'.$id, 0750, true);

        return $this->status($user, $id);
    }

    public function session(User $user, string $id): array
    {
        $s = Str::isUuid($id) ? Cache::get($this->key($id)) : null;
        if (! $s || $s['user_id'] !== $user->id) {
            throw new ApiException('Upload session not found or expired.', 'not_found', 404);
        }

        return $s;
    }

    public function putChunk(User $user, string $id, int $index, $stream): array
    {
        $s = $this->session($user, $id);
        if ($index < 0 || $index >= $s['total_chunks']) {
            throw new ApiException('Chunk index out of range.', 'validation_failed', 422);
        }
        $expected = $index === $s['total_chunks'] - 1 ? $s['size'] - $index * $s['chunk_size'] : $s['chunk_size'];
        $tmp = $this->root()."/$id/$index.part";
        $out = fopen($tmp, 'wb');
        $written = stream_copy_to_stream($stream, $out, $expected + 1); // read at most one byte too many to detect oversize
        fclose($out);
        if ($written !== $expected) {
            @unlink($tmp);
            throw new ApiException("Chunk $index must be exactly $expected bytes (received $written).", 'validation_failed', 422);
        }
        rename($tmp, $this->root()."/$id/$index");

        return $this->status($user, $id);
    }

    public function status(User $user, string $id): array
    {
        $s = $this->session($user, $id);
        $received = [];
        for ($i = 0; $i < $s['total_chunks']; $i++) {
            if (is_file($this->root()."/$id/$i")) {
                $received[] = $i;
            }
        }

        return ['upload_id' => $id, 'name' => $s['name'], 'size' => $s['size'], 'chunk_size' => $s['chunk_size'],
            'total_chunks' => $s['total_chunks'], 'received_chunks' => $received, 'complete' => count($received) === $s['total_chunks']];
    }

    public function complete(User $user, string $id, ?int $apiKeyId = null): StoredFile
    {
        $s = $this->session($user, $id);
        $st = $this->status($user, $id);
        if (! $st['complete']) {
            $missing = array_values(array_diff(range(0, $s['total_chunks'] - 1), $st['received_chunks']));
            throw new ApiException('Upload incomplete: '.count($missing).' chunk(s) missing.', 'upload_incomplete', 409, ['missing_chunks' => array_slice($missing, 0, 100)]);
        }
        $dir = $this->root().'/'.$id;
        $assembled = $dir.'/assembled';
        $out = fopen($assembled, 'wb');
        for ($i = 0; $i < $s['total_chunks']; $i++) {
            $in = fopen("$dir/$i", 'rb');
            stream_copy_to_stream($in, $out);
            fclose($in);
        }
        fclose($out);
        try {
            if (filesize($assembled) !== $s['size']) {
                throw new ApiException('Assembled file size does not match the declared size.', 'upload_failed', 422);
            }
            $file = $this->ingest->ingestPath($assembled, $s['name'], $user, (bool) $s['sandbox'], $apiKeyId);
        } finally {
            $this->discard($id);
        }

        return $file;
    }

    public function discard(string $id): void
    {
        $dir = $this->root().'/'.$id;
        foreach (glob($dir.'/*') ?: [] as $f) {
            @unlink($f);
        }
        @rmdir($dir);
        Cache::forget($this->key($id));
    }

    /** Remove abandoned chunk directories (scheduled). */
    public function purgeStale(): int
    {
        $n = 0;
        foreach (glob($this->root().'/*', GLOB_ONLYDIR) ?: [] as $dir) {
            if (filemtime($dir) < time() - self::TTL_HOURS * 3600 && ! Cache::has($this->key(basename($dir)))) {
                $this->discard(basename($dir));
                $n++;
            }
        }

        return $n;
    }
}
