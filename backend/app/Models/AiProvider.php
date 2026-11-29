<?php

namespace App\Models;

use Illuminate\Database\Eloquent\Model;
use Illuminate\Database\Eloquent\Relations\BelongsTo;
use Illuminate\Database\Eloquent\Relations\HasMany;
use Illuminate\Database\Eloquent\Relations\BelongsToMany;

class AiProvider extends Model
{

    protected $hidden = ['api_key'];
    protected $table = 'ai_providers';

    protected $guarded = ['id'];

    protected function casts(): array
    {
        return ['api_key' => 'encrypted', 'is_default' => 'boolean', 'active' => 'boolean', 'zero_retention' => 'boolean'];
    }

}
