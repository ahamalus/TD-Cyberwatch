<?php

namespace App\Models;

use Illuminate\Database\Eloquent\Model;
use Illuminate\Database\Eloquent\Relations\BelongsTo;
use Illuminate\Database\Eloquent\Relations\HasMany;
use Illuminate\Database\Eloquent\Relations\BelongsToMany;

class ProcessingResult extends Model
{

    protected $table = 'processing_results';

    protected $guarded = ['id'];

    protected function casts(): array
    {
        return [];
    }

}
