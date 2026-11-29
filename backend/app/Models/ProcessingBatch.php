<?php

namespace App\Models;

use App\Models\Concerns\HasUuid;
use Illuminate\Database\Eloquent\Model;
use Illuminate\Database\Eloquent\Relations\BelongsTo;
use Illuminate\Database\Eloquent\Relations\HasMany;

class ProcessingBatch extends Model
{
    use HasUuid;

    protected $guarded = ['id'];

    protected function casts(): array
    {
        return ['params' => 'array', 'finished_at' => 'datetime'];
    }

    public function getRouteKeyName(): string
    {
        return 'uuid';
    }

    public function jobs(): HasMany
    {
        return $this->hasMany(ProcessingJob::class, 'batch_id');
    }

    public function user(): BelongsTo
    {
        return $this->belongsTo(User::class);
    }

    /** Recompute counters from the jobs table (idempotent; safe under concurrency). */
    public function refreshCounters(): void
    {
        $counts = $this->jobs()->selectRaw('status, count(*) as c')->groupBy('status')->pluck('c', 'status');
        $completed = (int) ($counts['completed'] ?? 0);
        $failed = (int) ($counts['failed'] ?? 0);
        $cancelled = (int) ($counts['cancelled'] ?? 0);
        $done = $completed + $failed + $cancelled;
        $status = $done >= $this->total_jobs
            ? ($failed === 0 && $cancelled === 0 ? 'completed' : ($completed === 0 ? ($cancelled === $this->total_jobs ? 'cancelled' : 'failed') : 'completed_with_errors'))
            : ($done > 0 || ($counts['processing'] ?? 0) > 0 ? 'processing' : 'queued');
        $this->update(['completed_jobs' => $completed, 'failed_jobs' => $failed, 'status' => $status,
            'finished_at' => $done >= $this->total_jobs ? ($this->finished_at ?? now()) : null]);
    }
}
