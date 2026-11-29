<?php

namespace App\Models;

use Illuminate\Database\Eloquent\Model;
use Illuminate\Database\Eloquent\Relations\BelongsTo;
use Illuminate\Database\Eloquent\Relations\HasMany;
use Illuminate\Database\Eloquent\Relations\BelongsToMany;

class FileComparison extends Model
{

    protected $table = 'file_comparisons';

    protected $guarded = ['id'];

    protected function casts(): array
    {
        return ['summary' => 'array'];
    }

}
