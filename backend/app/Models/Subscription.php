<?php

namespace App\Models;

use Illuminate\Database\Eloquent\Model;
use Illuminate\Database\Eloquent\Relations\BelongsTo;
use Illuminate\Database\Eloquent\Relations\HasMany;
use Illuminate\Database\Eloquent\Relations\BelongsToMany;
use App\Models\Concerns\HasUuid;
class Subscription extends Model
{
    use HasUuid;
    protected $table = 'subscriptions';

    protected $guarded = ['id'];

    protected function casts(): array
    {
        return ['trial_ends_at' => 'datetime', 'current_period_start' => 'datetime', 'current_period_end' => 'datetime', 'cancelled_at' => 'datetime', 'cancel_at_period_end' => 'boolean'];
    }

    public function plan(): BelongsTo
    {
        return $this->belongsTo(Plan::class);
    }

    public function user(): BelongsTo
    {
        return $this->belongsTo(User::class);
    }

    public function scheduledPlan(): BelongsTo
    {
        return $this->belongsTo(Plan::class, "scheduled_plan_id");
    }

    public function isActive(): bool
    {
        return in_array($this->status, ["active", "trialing", "past_due"], true)
            && (! $this->current_period_end || $this->current_period_end->isFuture());
    }
}
