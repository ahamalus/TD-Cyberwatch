<?php

namespace App\Models;

use Illuminate\Database\Eloquent\Model;
use Illuminate\Database\Eloquent\Relations\BelongsTo;
use Illuminate\Database\Eloquent\Relations\HasMany;
use Illuminate\Database\Eloquent\Relations\BelongsToMany;
use App\Models\Concerns\HasUuid;
class Report extends Model
{
    use HasUuid;
    protected $table = 'reports';

    protected $guarded = ['id'];

    protected function casts(): array
    {
        return [];
    }

}
