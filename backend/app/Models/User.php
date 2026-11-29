<?php

namespace App\Models;

use Illuminate\Contracts\Auth\MustVerifyEmail;
use Illuminate\Database\Eloquent\Relations\BelongsTo;
use Illuminate\Database\Eloquent\Relations\BelongsToMany;
use Illuminate\Database\Eloquent\Relations\HasMany;
use Illuminate\Database\Eloquent\Factories\HasFactory;
use Illuminate\Database\Eloquent\SoftDeletes;
use Illuminate\Foundation\Auth\User as Authenticatable;
use Illuminate\Notifications\Notifiable;
use Laravel\Sanctum\HasApiTokens;

class User extends Authenticatable implements MustVerifyEmail
{
    use HasApiTokens, HasFactory, Notifiable, SoftDeletes;

    public const ROLES = ['user', 'support', 'admin', 'super_admin'];

    protected $fillable = ['name', 'email', 'password', 'locale', 'timezone', 'preferences'];

    /** In-memory defaults mirror the database defaults so freshly created models are consistent. */
    protected $attributes = ['role' => 'user', 'status' => 'active', 'locale' => 'en', 'timezone' => 'UTC'];

    protected $hidden = ['password', 'remember_token', 'two_factor_secret', 'two_factor_recovery_codes'];

    protected function casts(): array
    {
        return [
            'email_verified_at' => 'datetime',
            'password' => 'hashed',
            'two_factor_secret' => 'encrypted',
            'two_factor_recovery_codes' => 'encrypted:array',
            'two_factor_confirmed_at' => 'datetime',
            'last_login_at' => 'datetime',
            'deletion_requested_at' => 'datetime',
            'preferences' => 'array',
        ];
    }

    public function isAdmin(): bool
    {
        return in_array($this->role, ['admin', 'super_admin'], true);
    }

    public function isStaff(): bool
    {
        return in_array($this->role, ['support', 'admin', 'super_admin'], true);
    }

    public function hasTwoFactor(): bool
    {
        return $this->two_factor_confirmed_at !== null;
    }

    public function hasPermission(string $permission): bool
    {
        return Role::where('slug', $this->role)->whereHas('permissions', fn ($q) => $q->where('slug', $permission))->exists();
    }

    public function organisations(): BelongsToMany
    {
        return $this->belongsToMany(Organisation::class, 'organisation_members')->withPivot('role')->withTimestamps();
    }

    public function currentOrganisation(): BelongsTo
    {
        return $this->belongsTo(Organisation::class, 'current_organisation_id');
    }

    public function roleIn(?Organisation $org): ?string
    {
        if (! $org) {
            return null;
        }

        return $org->members()->where('user_id', $this->id)->value('role');
    }

    public function files(): HasMany
    {
        return $this->hasMany(StoredFile::class);
    }

    public function jobs(): HasMany
    {
        return $this->hasMany(ProcessingJob::class);
    }

    public function subscriptions(): HasMany
    {
        return $this->hasMany(Subscription::class);
    }

    public function apiKeys(): HasMany
    {
        return $this->hasMany(ApiKey::class);
    }
}
