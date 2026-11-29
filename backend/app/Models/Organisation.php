<?php

namespace App\Models;

use Illuminate\Database\Eloquent\Model;
use Illuminate\Database\Eloquent\Relations\BelongsTo;
use Illuminate\Database\Eloquent\Relations\HasMany;
use Illuminate\Database\Eloquent\Relations\BelongsToMany;
use Illuminate\Database\Eloquent\SoftDeletes;
use App\Models\Concerns\HasUuid;
class Organisation extends Model
{
    use HasUuid, SoftDeletes;
    protected $table = 'organisations';

    protected $guarded = ['id'];

    protected function casts(): array
    {
        return ['settings' => 'array'];
    }

    public function owner(): BelongsTo
    {
        return $this->belongsTo(User::class, "owner_id");
    }

    public function members(): HasMany
    {
        return $this->hasMany(OrganisationMember::class);
    }

    public function users(): BelongsToMany
    {
        return $this->belongsToMany(User::class, "organisation_members")->withPivot("role")->withTimestamps();
    }

    public function invitations(): HasMany
    {
        return $this->hasMany(OrganisationInvitation::class);
    }

    public function getRouteKeyName(): string
    {
        return "uuid";
    }
}
