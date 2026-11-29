<?php

namespace App\Models;

use Illuminate\Database\Eloquent\Model;
use Illuminate\Database\Eloquent\Relations\BelongsTo;
use Illuminate\Database\Eloquent\Relations\HasMany;
use Illuminate\Database\Eloquent\Relations\BelongsToMany;

class SignatureRequestSigner extends Model
{

    protected $table = 'signature_request_signers';

    protected $guarded = ['id'];

    protected function casts(): array
    {
        return ['placement' => 'array', 'viewed_at' => 'datetime', 'signed_at' => 'datetime'];
    }

    public function request(): BelongsTo
    {
        return $this->belongsTo(SignatureRequest::class, "signature_request_id");
    }
}
