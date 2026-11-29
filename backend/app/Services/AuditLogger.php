<?php

namespace App\Services;

use App\Models\AuditLog;
use App\Models\User;
use Illuminate\Database\Eloquent\Model;

class AuditLogger
{
    public static function log(string $action, ?Model $subject = null, array $context = [], ?User $user = null): void
    {
        $user ??= auth()->user();
        $req = request();
        AuditLog::create([
            'user_id' => $user?->id,
            'organisation_id' => $user?->current_organisation_id,
            'action' => $action,
            'subject_type' => $subject ? class_basename($subject) : null,
            'subject_id' => $subject ? (string) ($subject->uuid ?? $subject->getKey()) : null,
            'ip' => $req?->ip(),
            'user_agent' => $req ? mb_substr((string) $req->userAgent(), 0, 255) : null,
            'context' => $context ?: null,
            'created_at' => now(),
        ]);
    }
}
