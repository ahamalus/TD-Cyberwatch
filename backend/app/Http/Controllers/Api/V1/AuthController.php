<?php

namespace App\Http\Controllers\Api\V1;

use App\Exceptions\ApiException;
use App\Http\Controllers\Controller;
use App\Http\Present;
use App\Models\User;
use App\Services\AuditLogger;
use App\Services\CreditService;
use App\Services\PlanService;
use App\Services\TwoFactorService;
use Illuminate\Auth\Events\PasswordReset;
use Illuminate\Auth\Events\Registered;
use Illuminate\Http\Request;
use Illuminate\Support\Facades\Auth;
use Illuminate\Support\Facades\Hash;
use Illuminate\Support\Facades\Password;
use Illuminate\Support\Facades\RateLimiter;
use Illuminate\Support\Str;
use Illuminate\Validation\Rules\Password as PasswordRule;

class AuthController extends Controller
{
    public function register(Request $request, CreditService $credits, PlanService $plans)
    {
        $data = $request->validate([
            'name' => ['required', 'string', 'max:120'],
            'email' => ['required', 'email:rfc', 'max:190', 'unique:users,email'],
            'password' => ['required', 'confirmed', PasswordRule::min(10)->letters()->numbers()],
        ]);
        $user = User::create(['name' => strip_tags($data['name']), 'email' => Str::lower($data['email']), 'password' => $data['password']]);
        $credits->grantMonthly($user, (int) $plans->freePlan()->limit('monthly_credits', 100));
        event(new Registered($user));
        Auth::guard('web')->login($user);
        if ($request->hasSession()) {
            $request->session()->regenerate();
        }
        AuditLogger::log('auth.registered', $user, [], $user);

        return response()->json(['user' => Present::user($user)], 201);
    }

    public function login(Request $request, TwoFactorService $tf)
    {
        $data = $request->validate(['email' => ['required', 'email'], 'password' => ['required', 'string'],
            'remember' => ['boolean'], 'code' => ['nullable', 'string', 'max:32']]);
        $key = 'login:'.Str::lower($data['email']).'|'.$request->ip();
        if (RateLimiter::tooManyAttempts($key, 5)) {
            throw new ApiException('Too many sign-in attempts. Try again in '.RateLimiter::availableIn($key).' seconds.', 'rate_limited', 429);
        }
        $user = User::where('email', Str::lower($data['email']))->first();
        if (! $user || ! Hash::check($data['password'], $user->password)) {
            RateLimiter::hit($key, 300);
            AuditLogger::log('auth.login_failed', null, ['email' => Str::lower($data['email'])]);
            throw new ApiException('These credentials do not match our records.', 'invalid_credentials', 422,
                ['errors' => ['email' => ['These credentials do not match our records.']]]);
        }
        if ($user->status !== 'active') {
            throw new ApiException('This account is '.str_replace('_', ' ', $user->status).'. Contact support.', 'account_disabled', 403);
        }
        if ($user->hasTwoFactor()) {
            if (empty($data['code'])) {
                throw new ApiException('Enter the code from your authenticator app.', 'two_factor_required', 423);
            }
            if (! $this->checkSecondFactor($user, $data['code'], $tf)) {
                RateLimiter::hit($key, 300);
                throw new ApiException('Invalid authentication code.', 'invalid_two_factor_code', 422);
            }
        }
        RateLimiter::clear($key);
        Auth::guard('web')->login($user, (bool) ($data['remember'] ?? false));
        if ($request->hasSession()) {
            $request->session()->regenerate();
        }
        $user->forceFill(['last_login_at' => now(), 'last_login_ip' => $request->ip()])->save();
        AuditLogger::log('auth.login', $user, [], $user);

        return response()->json(['user' => Present::user($user)]);
    }

    private function checkSecondFactor(User $user, string $code, TwoFactorService $tf): bool
    {
        if ($tf->verify($user->two_factor_secret, $code)) {
            return true;
        }
        $hashes = $user->two_factor_recovery_codes ?? [];
        $h = hash('sha256', strtolower(trim($code)));
        if (in_array($h, $hashes, true)) {
            $user->forceFill(['two_factor_recovery_codes' => array_values(array_diff($hashes, [$h]))])->save();
            AuditLogger::log('auth.recovery_code_used', $user, [], $user);

            return true;
        }

        return false;
    }

    public function logout(Request $request)
    {
        AuditLogger::log('auth.logout');
        Auth::guard('web')->logout();
        if ($request->hasSession()) {
            $request->session()->invalidate();
            $request->session()->regenerateToken();
        }

        return response()->noContent();
    }

    public function me(Request $request)
    {
        return response()->json(['user' => Present::user($request->user())]);
    }

    public function forgot(Request $request)
    {
        $request->validate(['email' => ['required', 'email']]);
        Password::sendResetLink(['email' => Str::lower($request->email)]);

        return response()->json(['message' => 'If an account exists for that address, a reset link has been sent.']);
    }

    public function reset(Request $request)
    {
        $request->validate(['token' => ['required'], 'email' => ['required', 'email'],
            'password' => ['required', 'confirmed', PasswordRule::min(10)->letters()->numbers()]]);
        $status = Password::reset($request->only('email', 'password', 'password_confirmation', 'token'), function (User $user, string $password) {
            $user->forceFill(['password' => $password, 'remember_token' => Str::random(60)])->save();
            event(new PasswordReset($user));
            AuditLogger::log('auth.password_reset', $user, [], $user);
        });
        if ($status !== Password::PASSWORD_RESET) {
            throw new ApiException(__($status), 'invalid_token', 422);
        }

        return response()->json(['message' => 'Your password has been reset.']);
    }

    public function resend(Request $request)
    {
        if (! $request->user()->hasVerifiedEmail()) {
            $request->user()->sendEmailVerificationNotification();
        }

        return response()->json(['message' => 'Verification email sent.']);
    }

    public function verify(Request $request, int $id, string $hash)
    {
        $user = User::findOrFail($id);
        if (! hash_equals(sha1($user->getEmailForVerification()), $hash)) {
            abort(403);
        }
        if (! $user->hasVerifiedEmail()) {
            $user->markEmailAsVerified();
            AuditLogger::log('auth.email_verified', $user, [], $user);
        }

        return redirect(rtrim(config('metastudio.frontend_url'), '/').'/dashboard?verified=1');
    }
}
