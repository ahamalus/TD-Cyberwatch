<?php

namespace App\Models;

use App\Models\Concerns\HasUuid;
use Illuminate\Database\Eloquent\Model;
use Illuminate\Database\Eloquent\Relations\BelongsTo;
use Illuminate\Database\Eloquent\Relations\BelongsToMany;
use Illuminate\Database\Eloquent\Relations\HasMany;

class ProcessingJob extends Model
{
    use HasUuid;

    public const STATUSES = ['pending', 'validating', 'queued', 'processing', 'verifying', 'completed', 'failed', 'cancelled', 'expired'];

    public const TERMINAL = ['completed', 'failed', 'cancelled', 'expired'];

    protected $guarded = ['id'];

    protected function casts(): array
    {
        return [
            'params' => 'array', 'result_data' => 'array', 'warnings' => 'array',
            'queued_at' => 'datetime', 'started_at' => 'datetime', 'finished_at' => 'datetime', 'expires_at' => 'datetime',
        ];
    }

    public function getRouteKeyName(): string
    {
        return 'uuid';
    }

    public function user(): BelongsTo
    {
        return $this->belongsTo(User::class);
    }

    public function batch(): BelongsTo
    {
        return $this->belongsTo(ProcessingBatch::class, 'batch_id');
    }

    public function inputs(): BelongsToMany
    {
        return $this->belongsToMany(StoredFile::class, 'processing_job_inputs', 'processing_job_id', 'file_id')
            ->withPivot('position')->orderByPivot('position');
    }

    public function outputs(): HasMany
    {
        return $this->hasMany(StoredFile::class, 'processing_job_id');
    }

    public function steps(): HasMany
    {
        return $this->hasMany(ProcessingJobStep::class)->orderBy('id');
    }

    public function isTerminal(): bool
    {
        return in_array($this->status, self::TERMINAL, true);
    }

    public function step(string $name, string $status, ?string $message = null): void
    {
        $existing = $this->steps()->where('name', $name)->first();
        if ($existing) {
            $existing->update(['status' => $status, 'message' => $message,
                'finished_at' => in_array($status, ['done', 'failed'], true) ? now() : null]);

            return;
        }
        $this->steps()->create(['name' => $name, 'status' => $status, 'message' => $message, 'started_at' => now(),
            'finished_at' => in_array($status, ['done', 'failed'], true) ? now() : null]);
    }
}
