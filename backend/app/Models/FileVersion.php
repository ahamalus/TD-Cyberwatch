<?php

namespace App\Models;

use Illuminate\Database\Eloquent\Model;
use Illuminate\Database\Eloquent\Relations\BelongsTo;
use Illuminate\Database\Eloquent\Relations\HasMany;
use Illuminate\Database\Eloquent\Relations\BelongsToMany;

class FileVersion extends Model
{

    protected $table = 'file_versions';

    protected $guarded = ['id'];

    protected function casts(): array
    {
        return [];
    }

    public function versionFile(): BelongsTo
    {
        return $this->belongsTo(StoredFile::class, "version_file_id");
    }
}
