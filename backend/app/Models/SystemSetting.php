<?php

namespace App\Models;

use Illuminate\Database\Eloquent\Model;
use Illuminate\Database\Eloquent\Relations\BelongsTo;
use Illuminate\Database\Eloquent\Relations\HasMany;
use Illuminate\Database\Eloquent\Relations\BelongsToMany;

class SystemSetting extends Model
{

    protected $table = 'system_settings';

    protected $guarded = ['id'];

    protected function casts(): array
    {
        return ['value' => 'array'];
    }

    public static function get(string $key, mixed $default = null): mixed
    {
        $row = static::where("key", $key)->first();

        return $row ? ($row->value["v"] ?? $default) : $default;
    }

    public static function put(string $key, mixed $value): void
    {
        static::updateOrCreate(["key" => $key], ["value" => ["v" => $value]]);
    }
}
