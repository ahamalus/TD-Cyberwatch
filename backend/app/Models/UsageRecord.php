<?php

namespace App\Models;

use Illuminate\Database\Eloquent\Model;
use Illuminate\Database\Eloquent\Relations\BelongsTo;
use Illuminate\Database\Eloquent\Relations\HasMany;
use Illuminate\Database\Eloquent\Relations\BelongsToMany;

class UsageRecord extends Model
{

    protected $table = 'usage_records';

    protected $guarded = ['id'];

    protected function casts(): array
    {
        return ['usage_date' => 'date', 'succeeded' => 'boolean'];
    }

}
