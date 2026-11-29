<?php

namespace App\Models;

use Illuminate\Database\Eloquent\Model;
use Illuminate\Database\Eloquent\Relations\BelongsTo;
use Illuminate\Database\Eloquent\Relations\HasMany;
use Illuminate\Database\Eloquent\Relations\BelongsToMany;

class Signature extends Model
{

    protected $table = 'signatures';

    protected $guarded = ['id'];

    protected function casts(): array
    {
        return ['signed_at' => 'datetime'];
    }

}
