<?php

namespace App\Models;

use Illuminate\Database\Eloquent\Model;
use Illuminate\Database\Eloquent\Relations\BelongsTo;
use Illuminate\Database\Eloquent\Relations\HasMany;
use Illuminate\Database\Eloquent\Relations\BelongsToMany;

class MetadataField extends Model
{
    public $timestamps = false;
    protected $table = 'metadata_fields';

    protected $guarded = ['id'];

    protected function casts(): array
    {
        return [];
    }

}
