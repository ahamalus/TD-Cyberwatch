<?php

namespace App\Models;

use Illuminate\Database\Eloquent\Model;
use Illuminate\Database\Eloquent\Relations\BelongsTo;
use Illuminate\Database\Eloquent\Relations\HasMany;
use Illuminate\Database\Eloquent\Relations\BelongsToMany;
use App\Models\Concerns\HasUuid;
class Webhook extends Model
{
    use HasUuid;

    protected $hidden = ['secret'];
    protected $table = 'webhooks';

    protected $guarded = ['id'];

    protected function casts(): array
    {
        return ['events' => 'array', 'active' => 'boolean', 'secret' => 'encrypted', 'last_delivered_at' => 'datetime'];
    }

    public function deliveries(): HasMany
    {
        return $this->hasMany(WebhookDelivery::class);
    }
}
