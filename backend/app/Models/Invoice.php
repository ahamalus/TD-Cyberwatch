<?php

namespace App\Models;

use Illuminate\Database\Eloquent\Model;
use Illuminate\Database\Eloquent\Relations\BelongsTo;
use Illuminate\Database\Eloquent\Relations\HasMany;
use Illuminate\Database\Eloquent\Relations\BelongsToMany;
use App\Models\Concerns\HasUuid;
class Invoice extends Model
{
    use HasUuid;
    protected $table = 'invoices';

    protected $guarded = ['id'];

    protected function casts(): array
    {
        return ['lines' => 'array', 'billing_details' => 'array', 'issued_at' => 'datetime', 'due_at' => 'datetime', 'paid_at' => 'datetime'];
    }

    public function user(): BelongsTo
    {
        return $this->belongsTo(User::class);
    }
}
