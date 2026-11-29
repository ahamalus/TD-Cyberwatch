<?php

namespace App\Services;

use App\Models\CreditTransaction;
use App\Models\User;
use Illuminate\Support\Facades\DB;

/** Immutable credit ledger. The balance is the balance_after of the latest row. */
class CreditService
{
    public function balance(User $user): int
    {
        return (int) (CreditTransaction::where('user_id', $user->id)->latest('id')->value('balance_after') ?? 0);
    }

    public function apply(User $user, int $delta, string $reason, array $refs = []): CreditTransaction
    {
        return DB::transaction(function () use ($user, $delta, $reason, $refs) {
            // Serialise per-user ledger writes
            User::whereKey($user->id)->lockForUpdate()->first();
            $balance = $this->balance($user) + $delta;

            return CreditTransaction::create(array_merge([
                'user_id' => $user->id, 'organisation_id' => $user->current_organisation_id,
                'delta' => $delta, 'balance_after' => $balance, 'reason' => $reason,
            ], $refs));
        });
    }

    /** Grant the plan's monthly allowance once per calendar month (resets to the allowance, unused purchased credits kept). */
    public function grantMonthly(User $user, int $allowance): void
    {
        $already = CreditTransaction::where('user_id', $user->id)->where('reason', 'monthly_grant')
            ->where('created_at', '>=', now()->startOfMonth())->exists();
        if ($already || $allowance <= 0) {
            return;
        }
        $this->apply($user, $allowance, 'monthly_grant', ['note' => now()->format('Y-m')]);
    }
}
