<?php

namespace App\Models;

use Illuminate\Database\Eloquent\Model;
use Illuminate\Database\Eloquent\Relations\BelongsTo;
use Illuminate\Database\Eloquent\Relations\HasMany;
use Illuminate\Database\Eloquent\Relations\BelongsToMany;

class FileMetadata extends Model
{

    protected $table = 'file_metadata';

    protected $guarded = ['id'];

    protected function casts(): array
    {
        return ['summary' => 'array', 'groups' => 'array', 'editable' => 'array', 'extracted_at' => 'datetime'];
    }

    public function fields(): HasMany
    {
        return $this->hasMany(MetadataField::class);
    }
}
