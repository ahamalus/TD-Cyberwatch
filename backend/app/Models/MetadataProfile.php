<?php

namespace App\Models;

use Illuminate\Database\Eloquent\Model;
use Illuminate\Database\Eloquent\Relations\BelongsTo;
use Illuminate\Database\Eloquent\Relations\HasMany;
use Illuminate\Database\Eloquent\Relations\BelongsToMany;
use App\Models\Concerns\HasUuid;
class MetadataProfile extends Model
{
    use HasUuid;
    protected $table = 'metadata_profiles';

    protected $guarded = ['id'];

    protected function casts(): array
    {
        return ['set_fields' => 'array', 'remove_fields' => 'array', 'keep_fields' => 'array'];
    }

}
