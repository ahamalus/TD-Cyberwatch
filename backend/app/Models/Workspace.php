<?php

namespace App\Models;

use Illuminate\Database\Eloquent\Model;
use Illuminate\Database\Eloquent\Relations\BelongsTo;
use Illuminate\Database\Eloquent\Relations\HasMany;
use Illuminate\Database\Eloquent\Relations\BelongsToMany;
use Illuminate\Database\Eloquent\SoftDeletes;
use App\Models\Concerns\HasUuid;
class Workspace extends Model
{
    use HasUuid, SoftDeletes;
    protected $table = 'workspaces';

    protected $guarded = ['id'];

    protected function casts(): array
    {
        return [];
    }

}
