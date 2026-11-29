<?php

namespace App\Http\Controllers\Api\V1;

use App\Exceptions\ApiException;
use App\Http\Controllers\Controller;
use App\Http\Present;
use App\Models\AuditLog;
use App\Models\ProcessingJob;
use App\Models\StoredFile;
use App\Models\UsageRecord;
use App\Services\AuditLogger;
use App\Services\DownloadService;
use App\Services\TwoFactorService;
use App\Support\ZipBuilder;
use Illuminate\Http\Request;
use Illuminate\Support\Facades\Auth;
use Illuminate\Support\Facades\Hash;
use Illuminate\Support\Str;
use Illuminate\Validation\Rule;
use Illuminate\Validation\Rules\Password as PasswordRule;

class AccountController extends Controller
{
    public function usage(Request $request)
    {
        $days = max(7, min((int) $request->input('days', 30), 365));
        $from = now()->subDays($days - 1)->startOfDay();
        $rows = UsageRecord::where('user_id', $request->user()->id)->where('usage_date', '>=', $from->toDateString())
            ->selectRaw('usage_date, count(*) as jobs, sum(credits) as credits')->groupBy('usage_date')->get()
            ->keyBy(fn ($r) => \Illuminate\Support\Carbon::parse($r->usage_date)->toDateString());
        $series = [];
        for ($d = $from->copy(); $d <= now(); $d->addDay()) {
            $k = $d->toDateString();
            $series[] = ['date' => $k, 'jobs' => (int) ($rows[$k]->jobs ?? 0), 'credits' => (int) ($rows[$k]->credits ?? 0)];
        }
        $byTool = UsageRecord::where('user_id', $request->user()->id)->where('usage_date', '>=', $from->toDateString())
            ->selectRaw('tool_slug as tool, count(*) as count')->groupBy('tool_slug')->orderByDesc('count')->limit(10)->get();

        return response()->json(['series' => $series, 'by_tool' => $byTool]);
    }

    public function updateProfile(Request $request)
    {
        $u = $request->user();
        $data = $request->validate(['name' => ['required', 'string', 'max:120'],
            'email' => ['required', 'email:rfc', 'max:190', Rule::unique('users', 'email')->ignore($u->id)],
            'locale' => ['nullable', 'string', 'max:10'], 'timezone' => ['nullable', 'timezone']]);
        $emailChanged = Str::lower($data['email']) !== $u->email;
        $u->fill(['name' => strip_tags($data['name']), 'email' => Str::lower($data['email']),
            'locale' => $data['locale'] ?? $u->locale, 'timezone' => $data['timezone'] ?? $u->timezone]);
        if ($emailChanged) {
            $u->email_verified_at = null;
        }
        $u->save();
        if ($emailChanged) {
            $u->sendEmailVerificationNotification();
        }
        AuditLogger::log('account.profile_updated', $u, ['email_changed' => $emailChanged]);

        return response()->json(['user' => Present::user($u)]);
    }

    public function updatePassword(Request $request)
    {
        $request->validate(['current_password' => ['required', 'current_password'],
            'password' => ['required', 'confirmed', PasswordRule::min(10)->letters()->numbers()]]);
        $request->user()->update(['password' => $request->password]);
        Auth::guard('web')->logoutOtherDevices($request->password);
        AuditLogger::log('account.password_changed');

        return response()->json(['message' => 'Password updated. Other sessions were signed out.']);
    }

    public function enableTwoFactor(Request $request, TwoFactorService $tf)
    {
        $u = $request->user();
        if ($u->hasTwoFactor()) {
            throw new ApiException('Two-factor authentication is already enabled.', 'conflict', 409);
        }
        $secret = $tf->generateSecret();
        $u->forceFill(['two_factor_secret' => $secret, 'two_factor_confirmed_at' => null])->save();

        return response()->json(['secret' => $secret, 'otpauth_url' => $tf->otpauthUrl($secret, $u->email)]);
    }

    public function confirmTwoFactor(Request $request, TwoFactorService $tf)
    {
        $request->validate(['code' => ['required', 'string']]);
        $u = $request->user();
        if (! $u->two_factor_secret || ! $tf->verify($u->two_factor_secret, $request->code)) {
            throw new ApiException('That code is not valid. Check your device time and try again.', 'invalid_two_factor_code', 422);
        }
        [$plain, $hashes] = $tf->recoveryCodes();
        $u->forceFill(['two_factor_confirmed_at' => now(), 'two_factor_recovery_codes' => $hashes])->save();
        AuditLogger::log('account.two_factor_enabled');

        return response()->json(['recovery_codes' => $plain]);
    }

    public function disableTwoFactor(Request $request)
    {
        $request->validate(['password' => ['required', 'current_password']]);
        $request->user()->forceFill(['two_factor_secret' => null, 'two_factor_recovery_codes' => null, 'two_factor_confirmed_at' => null])->save();
        AuditLogger::log('account.two_factor_disabled');

        return response()->json(['message' => 'Two-factor authentication disabled.']);
    }

    /** GDPR-style export: account data as JSON plus the user's current (unexpired) files. */
    public function export(Request $request, DownloadService $downloads)
    {
        $u = $request->user();
        $data = [
            'exported_at' => now()->toIso8601String(),
            'account' => Present::user($u),
            'jobs' => ProcessingJob::where('user_id', $u->id)->get(['uuid', 'tool_slug', 'status', 'params', 'created_at', 'finished_at']),
            'files' => StoredFile::where('user_id', $u->id)->get(['uuid', 'original_name', 'kind', 'size', 'detected_format', 'sha256', 'created_at', 'expires_at']),
            'usage' => UsageRecord::where('user_id', $u->id)->get(['tool_slug', 'credits', 'succeeded', 'usage_date']),
            'audit_log' => AuditLog::where('user_id', $u->id)->latest('id')->limit(5000)->get(['action', 'ip', 'created_at']),
            'subscriptions' => $u->subscriptions()->with('plan:id,slug')->get(['uuid', 'plan_id', 'status', 'created_at']),
        ];
        $files = StoredFile::where('user_id', $u->id)->where('kind', 'upload')->get()->all();
        $zip = ZipBuilder::build($u, $files, 'metastudio-data-export.zip', now()->addDay(),
            ['account-data.json' => json_encode($data, JSON_PRETTY_PRINT | JSON_UNESCAPED_UNICODE)]);
        AuditLogger::log('account.data_exported');

        return response()->json($downloads->link($zip, 60));
    }

    public function destroy(Request $request)
    {
        $request->validate(['password' => ['required', 'current_password'], 'confirm' => ['required', 'in:DELETE']]);
        $u = $request->user();
        $u->forceFill(['status' => 'pending_deletion', 'deletion_requested_at' => now()])->save();
        AuditLogger::log('account.deletion_requested');
        Auth::guard('web')->logout();
        if ($request->hasSession()) {
            $request->session()->invalidate();
        }

        return response()->json(['message' => 'Your account is scheduled for deletion in '.config('metastudio.retention.account_deletion_grace_days').' days. Sign in and contact support to cancel.']);
    }

    public function notifications(Request $request)
    {
        return response()->json(['data' => $request->user()->notifications()->latest()->limit(30)->get()
            ->map(fn ($n) => ['id' => $n->id, 'data' => $n->data, 'read_at' => $n->read_at, 'created_at' => $n->created_at])]);
    }

    public function readNotifications(Request $request)
    {
        $request->user()->unreadNotifications->markAsRead();

        return response()->noContent();
    }
}
