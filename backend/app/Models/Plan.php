<?php

namespace App\Models;

use Illuminate\Database\Eloquent\Model;
use Illuminate\Database\Eloquent\Relations\BelongsTo;
use Illuminate\Database\Eloquent\Relations\HasMany;
use Illuminate\Database\Eloquent\Relations\BelongsToMany;

class Plan extends Model
{

    protected $table = 'plans';

    protected $guarded = ['id'];

    protected function casts(): array
    {
        return ['limits' => 'array', 'features' => 'array', 'prices' => 'array', 'gateway_plan_codes' => 'array', 'is_public' => 'boolean', 'is_active' => 'boolean'];
    }

    public function limit(string $key, mixed $default = null): mixed
    {
        return $this->limits[$key] ?? $default;
    }

    public function priceFor(string $currency, string $interval): ?int
    {
        $currency = strtoupper($currency);
        if ($currency === $this->currency) {
            return $interval === "yearly" ? $this->price_yearly_minor : $this->price_monthly_minor;
        }

        return $this->prices[$currency][$interval] ?? null;
    }
}
