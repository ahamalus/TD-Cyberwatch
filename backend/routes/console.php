<?php

use App\Models\ProcessingJob;
use App\Models\StoredFile;
use App\Models\Subscription;
use App\Models\User;
use App\Services\AuditLogger;
use App\Services\FileIngestService;
use Illuminate\Support\Facades\Artisan;
use Illuminate\Support\Facades\Schedule;

Artisan::command('metastudio:purge-expired', function (FileIngestService $files) {
    $n = 0;
    StoredFile::where('expires_at', '<', now())->chunkById(200, function ($chunk) use ($files, &$n) {
        foreach ($chunk as $f) {
            $files->purge($f);
            $n++;
        }
    });
    $expired = ProcessingJob::where('status', 'completed')->where('expires_at', '<', now())->update(['status' => 'expired']);
    // Remove empty result directories left behind
    $this->info("Purged {$n} expired files; {$expired} jobs marked expired.");
})->purpose('Securely delete files past their retention period');

Artisan::command('metastudio:process-account-deletions', function (FileIngestService $files) {
    $grace = (int) config('metastudio.retention.account_deletion_grace_days');
    User::where('status', 'pending_deletion')->where('deletion_requested_at', '<', now()->subDays($grace))->each(function (User $u) use ($files) {
        StoredFile::where('user_id', $u->id)->each(fn ($f) => $files->purge($f));
        $u->apiKeys()->update(['revoked_at' => now()]);
        $u->forceFill(['name' => 'Deleted user', 'email' => 'deleted-'.$u->id.'@invalid.local', 'password' => bin2hex(random_bytes(16)),
            'two_factor_secret' => null, 'two_factor_recovery_codes' => null])->save();
        AuditLogger::log('account.deleted', $u, [], null);
        $u->delete();
    });
})->purpose('Anonymise and delete accounts after the grace period');

Artisan::command('metastudio:expire-subscriptions', function (\App\Services\Billing\BillingService $billing) {
    // Scheduled downgrades whose period has ended
    Subscription::with('scheduledPlan', 'user')->whereNotNull('scheduled_plan_id')->whereIn('status', ['active', 'past_due'])
        ->where('current_period_end', '<', now())->get()->each(function (Subscription $s) use ($billing) {
            $target = $s->scheduledPlan;
            if ($target->slug === 'free') {
                $billing->activate($s->user, $target, 'monthly', null, null, null);
                $s->user->notify(new \App\Notifications\BillingAlert('downgraded', $target->name));
            } else {
                $s->update(['status' => 'expired', 'scheduled_plan_id' => null]);
                $s->user->notify(new \App\Notifications\BillingAlert('downgrade_needs_checkout', $target->name));
            }
        });
    $n = Subscription::whereIn('status', ['active', 'past_due'])->whereNotNull('current_period_end')
        ->where('current_period_end', '<', now()->subDays(3))
        ->where(fn ($q) => $q->where('cancel_at_period_end', true)->orWhereNull('gateway_subscription_id')->orWhere('status', 'past_due'))
        ->update(['status' => 'expired']);
    $this->info("Expired {$n} subscriptions.");
})->purpose('Expire lapsed or cancelled subscriptions');

Artisan::command('metastudio:reap-stuck-jobs', function () {
    $n = ProcessingJob::whereIn('status', ['processing', 'verifying'])->where('started_at', '<', now()->subMinutes(30))
        ->update(['status' => 'failed', 'error_code' => 'engine_timeout', 'error_message' => 'Processing exceeded the time limit.', 'finished_at' => now()]);
    $this->info("Marked {$n} stuck jobs as failed.");
})->purpose('Fail jobs whose worker died mid-processing');

Artisan::command('metastudio:purge-stale-chunks', function (\App\Services\ChunkedUploadService $uploads) {
    $this->info('Removed '.$uploads->purgeStale().' abandoned chunked uploads.');
})->purpose('Delete abandoned chunked-upload sessions');

Schedule::command('metastudio:purge-stale-chunks')->hourly();
Schedule::command('metastudio:purge-expired')->everyFifteenMinutes()->withoutOverlapping();
Schedule::command('metastudio:reap-stuck-jobs')->everyTenMinutes();
Schedule::command('metastudio:expire-subscriptions')->hourly();
Schedule::command('metastudio:process-account-deletions')->daily();
Schedule::command('queue:prune-failed --hours=720')->daily();
Schedule::command('auth:clear-resets')->everyFifteenMinutes();
