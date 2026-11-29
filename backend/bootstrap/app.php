<?php

use App\Http\Middleware\EnsureActiveAccount;
use App\Http\Middleware\EnsureRole;
use App\Http\Middleware\SecurityHeaders;
use Illuminate\Auth\AuthenticationException;
use Illuminate\Database\Eloquent\ModelNotFoundException;
use Illuminate\Foundation\Application;
use Illuminate\Foundation\Configuration\Exceptions;
use Illuminate\Foundation\Configuration\Middleware;
use Illuminate\Http\Exceptions\ThrottleRequestsException;
use Illuminate\Http\Request;
use Illuminate\Validation\ValidationException;
use Symfony\Component\HttpKernel\Exception\HttpExceptionInterface;
use Symfony\Component\HttpKernel\Exception\NotFoundHttpException;

return Application::configure(basePath: dirname(__DIR__))
    ->withRouting(
        web: __DIR__.'/../routes/web.php',
        api: __DIR__.'/../routes/api.php',
        commands: __DIR__.'/../routes/console.php',
        health: '/up',
    )
    ->withMiddleware(function (Middleware $middleware): void {
        $middleware->statefulApi();
        $middleware->append(SecurityHeaders::class);
        $middleware->alias(['role' => EnsureRole::class, 'active' => EnsureActiveAccount::class]);
        $middleware->validateCsrfTokens(except: ['api/v1/billing/webhooks/*', 'api/public/*']);
        $middleware->trustProxies(at: env('TRUSTED_PROXIES', '127.0.0.1'));
    })
    ->withExceptions(function (Exceptions $exceptions): void {
        $exceptions->shouldRenderJsonWhen(fn (Request $request) => $request->is('api/*') || $request->expectsJson());
        $exceptions->render(function (Throwable $e, Request $request) {
            if (! $request->is('api/*')) {
                return null;
            }
            return match (true) {
                $e instanceof ValidationException => response()->json(['message' => $e->getMessage(), 'code' => 'validation_failed', 'errors' => $e->errors()], 422),
                $e instanceof AuthenticationException => response()->json(['message' => 'Please sign in to continue.', 'code' => 'unauthenticated'], 401),
                $e instanceof ModelNotFoundException, $e instanceof NotFoundHttpException => response()->json(['message' => 'Not found.', 'code' => 'not_found'], 404),
                $e instanceof ThrottleRequestsException => response()->json(['message' => 'Too many requests. Please slow down.', 'code' => 'rate_limited'], 429, $e->getHeaders()),
                $e instanceof HttpExceptionInterface => response()->json(['message' => $e->getMessage() ?: 'Request failed.', 'code' => $e->getStatusCode() === 403 ? 'forbidden' : 'http_error'], $e->getStatusCode(), $e->getHeaders()),
                default => null,
            };
        });
    })->create();
