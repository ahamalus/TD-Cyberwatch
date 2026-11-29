<?php

namespace App\Models;

use Illuminate\Database\Eloquent\Model;
use Illuminate\Database\Eloquent\Relations\BelongsTo;
use Illuminate\Database\Eloquent\Relations\HasMany;
use Illuminate\Database\Eloquent\Relations\BelongsToMany;

class FileHash extends Model
{

    protected $table = 'file_hashes';

    protected $guarded = ['id'];

    protected function casts(): array
    {
        return [];
    }

}
