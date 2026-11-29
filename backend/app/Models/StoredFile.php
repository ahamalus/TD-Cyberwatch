<?php

namespace App\Models;

use App\Models\Concerns\HasUuid;
use Illuminate\Database\Eloquent\Builder;
use Illuminate\Database\Eloquent\Model;
use Illuminate\Database\Eloquent\Relations\BelongsTo;
use Illuminate\Database\Eloquent\Relations\HasMany;
use Illuminate\Database\Eloquent\Relations\HasOne;
use Illuminate\Database\Eloquent\SoftDeletes;

/** A file stored on the private disk (uploads and processing results). Table: files */
class StoredFile extends Model
{
    use HasUuid, SoftDeletes;

    protected $table = 'files';

    protected $guarded = ['id'];

    protected function casts(): array
    {
        return ['expires_at' => 'datetime', 'extension_mismatch' => 'boolean'];
    }

    public function getRouteKeyName(): string
    {
        return 'uuid';
    }

    public function user(): BelongsTo
    {
        return $this->belongsTo(User::class);
    }

    public function parent(): BelongsTo
    {
        return $this->belongsTo(StoredFile::class, 'parent_file_id');
    }

    public function job(): BelongsTo
    {
        return $this->belongsTo(ProcessingJob::class, 'processing_job_id');
    }

    public function metadata(): HasOne
    {
        return $this->hasOne(FileMetadata::class, 'file_id');
    }

    public function hashes(): HasMany
    {
        return $this->hasMany(FileHash::class, 'file_id');
    }

    public function versions(): HasMany
    {
        return $this->hasMany(FileVersion::class, 'file_id')->orderBy('version');
    }

    /** Files visible to a user: own files, or files of an organisation they belong to (when org context active). */
    public function scopeVisibleTo(Builder $q, User $user): Builder
    {
        $orgIds = $user->organisations()->pluck('organisations.id');

        return $q->where(function ($w) use ($user, $orgIds) {
            $w->where('user_id', $user->id);
            if ($orgIds->isNotEmpty()) {
                $w->orWhereIn('organisation_id', $orgIds);
            }
        });
    }

    /** Path relative to the shared processing storage root. */
    public function sharedPath(): string
    {
        return $this->storage_path;
    }

    public function absolutePath(): string
    {
        return rtrim(config('metastudio.processing.storage_root'), '/').'/'.$this->storage_path;
    }
}
