<?php

namespace App\Models;

use Illuminate\Database\Eloquent\Model;
use Illuminate\Database\Eloquent\Relations\BelongsTo;
use Illuminate\Database\Eloquent\Relations\HasMany;
use Illuminate\Database\Eloquent\Relations\BelongsToMany;

class AiUsage extends Model
{

    protected $table = 'ai_usage';

    protected $guarded = ['id'];

    protected function casts(): array
    {
        return [];
    }

}
