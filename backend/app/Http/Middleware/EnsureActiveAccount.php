<?php

namespace App\Http\Middleware;

use Closure;
use Illuminate\Http\Request;
use Illuminate\Support\Facades\Auth;

class EnsureActiveAccount
{
    public function handle(Request $request, Closure $next)
    {
        $user = $request->user();
        if ($user && $user->status !== 'active') {
            Auth::guard('web')->logout();

            return response()->json(['message' => 'This account is not active.', 'code' => 'account_disabled'], 403);
        }

        return $next($request);
    }
}
