<?php

use App\Http\Controllers\Api\PublicApi\PublicApiController;
use App\Http\Controllers\Api\V1\AccountController;
use App\Http\Controllers\Api\V1\Admin\AdminController;
use App\Http\Controllers\Api\V1\AuthController;
use App\Http\Controllers\Api\V1\BatchController;
use App\Http\Controllers\Api\V1\BillingController;
use App\Http\Controllers\Api\V1\ChunkedUploadController;
use App\Http\Controllers\Api\V1\DashboardController;
use App\Http\Controllers\Api\V1\DeveloperController;
use App\Http\Controllers\Api\V1\DownloadController;
use App\Http\Controllers\Api\V1\FileController;
use App\Http\Controllers\Api\V1\JobController;
use App\Http\Controllers\Api\V1\MetadataProfileController;
use App\Http\Controllers\Api\V1\OrganisationController;
use App\Http\Controllers\Api\V1\SignatureController;
use App\Http\Controllers\Api\V1\SupportController;
use App\Http\Controllers\Api\V1\ToolController;
use App\Http\Middleware\AuthenticateApiKey;
use Illuminate\Support\Facades\Route;

/*
| Application API — Sanctum stateful SPA session (cookie + CSRF).
*/
Route::prefix('v1')->group(function () {
    // Public
    Route::get('tools', [ToolController::class, 'index']);
    Route::get('tools/{slug}', [ToolController::class, 'show']);
    Route::get('plans', [ToolController::class, 'plans']);
    Route::get('status', [ToolController::class, 'status'])->middleware('throttle:30,1');
    Route::get('announcements', [ToolController::class, 'announcements']);

    Route::middleware('throttle:auth')->prefix('auth')->group(function () {
        Route::post('register', [AuthController::class, 'register']);
        Route::post('login', [AuthController::class, 'login']);
        Route::post('forgot-password', [AuthController::class, 'forgot']);
        Route::post('reset-password', [AuthController::class, 'reset']);
    });
    Route::get('auth/verify-email/{id}/{hash}', [AuthController::class, 'verify'])->middleware(['signed', 'throttle:6,1'])->name('verification.verify');

    // Signed download links (signature = authorisation)
    Route::get('download/{file}', DownloadController::class)->middleware(['signed:relative', 'throttle:120,1'])->name('download');

    // Public signer endpoints (token = authorisation)
    Route::middleware('throttle:60,1')->group(function () {
        Route::get('sign/{token}', [SignatureController::class, 'signerView']);
        Route::get('sign/{token}/document', [SignatureController::class, 'signerDocument']);
        Route::post('sign/{token}', [SignatureController::class, 'sign']);
        Route::post('sign/{token}/decline', [SignatureController::class, 'decline']);
    });

    // Payment gateway webhooks (signature verified in the controller; CSRF-exempt)
    Route::post('billing/webhooks/{gateway}', [BillingController::class, 'webhook'])->whereIn('gateway', ['paystack', 'stripe']);

    Route::middleware(['auth:sanctum', 'active'])->group(function () {
        Route::post('auth/logout', [AuthController::class, 'logout']);
        Route::get('auth/me', [AuthController::class, 'me']);
        Route::post('auth/email/resend', [AuthController::class, 'resend'])->middleware('throttle:3,1');

        Route::get('dashboard', DashboardController::class);

        Route::middleware('throttle:uploads')->post('files', [FileController::class, 'store']);
        Route::middleware('throttle:uploads')->post('uploads', [ChunkedUploadController::class, 'init']);
        Route::get('uploads/{id}', [ChunkedUploadController::class, 'show']);
        Route::put('uploads/{id}/chunks/{index}', [ChunkedUploadController::class, 'chunk'])->whereNumber('index')->middleware('throttle:1200,1');
        Route::post('uploads/{id}/complete', [ChunkedUploadController::class, 'complete']);
        Route::delete('uploads/{id}', [ChunkedUploadController::class, 'destroy']);
        Route::get('files', [FileController::class, 'index']);
        Route::get('files/{uuid}', [FileController::class, 'show']);
        Route::delete('files/{uuid}', [FileController::class, 'destroy']);
        Route::post('files/{uuid}/download-link', [FileController::class, 'downloadLink']);
        Route::get('files/{uuid}/preview', [FileController::class, 'preview']);

        Route::middleware('throttle:jobs')->group(function () {
            Route::post('jobs', [JobController::class, 'store']);
            Route::post('batches', [BatchController::class, 'store']);
        });
        Route::get('jobs', [JobController::class, 'index']);
        Route::get('jobs/{uuid}', [JobController::class, 'show']);
        Route::post('jobs/{uuid}/cancel', [JobController::class, 'cancel']);
        Route::post('jobs/{uuid}/retry', [JobController::class, 'retry']);
        Route::post('jobs/{uuid}/download-all', [JobController::class, 'downloadAll']);
        Route::get('batches', [BatchController::class, 'index']);
        Route::get('batches/{uuid}', [BatchController::class, 'show']);
        Route::post('batches/{uuid}/retry-failed', [BatchController::class, 'retryFailed']);
        Route::post('batches/{uuid}/cancel', [BatchController::class, 'cancel']);
        Route::post('batches/{uuid}/download', [BatchController::class, 'download']);

        Route::apiResource('metadata-profiles', MetadataProfileController::class)->only(['index', 'store'])->parameters(['metadata-profiles' => 'uuid']);
        Route::put('metadata-profiles/{uuid}', [MetadataProfileController::class, 'update']);
        Route::delete('metadata-profiles/{uuid}', [MetadataProfileController::class, 'destroy']);

        Route::prefix('account')->group(function () {
            Route::get('usage', [AccountController::class, 'usage']);
            Route::put('profile', [AccountController::class, 'updateProfile']);
            Route::put('password', [AccountController::class, 'updatePassword']);
            Route::post('two-factor', [AccountController::class, 'enableTwoFactor']);
            Route::post('two-factor/confirm', [AccountController::class, 'confirmTwoFactor'])->middleware('throttle:10,1');
            Route::delete('two-factor', [AccountController::class, 'disableTwoFactor']);
            Route::post('export', [AccountController::class, 'export'])->middleware('throttle:3,60');
        });
        Route::delete('account', [AccountController::class, 'destroy']);
        Route::get('notifications', [AccountController::class, 'notifications']);
        Route::post('notifications/read', [AccountController::class, 'readNotifications']);

        Route::get('organisations', [OrganisationController::class, 'index']);
        Route::post('organisations', [OrganisationController::class, 'store']);
        Route::get('organisations/{uuid}', [OrganisationController::class, 'show']);
        Route::post('organisations/{uuid}/invitations', [OrganisationController::class, 'invite'])->middleware('throttle:20,60');
        Route::patch('organisations/{uuid}/members/{userId}', [OrganisationController::class, 'updateMember']);
        Route::delete('organisations/{uuid}/members/{userId}', [OrganisationController::class, 'removeMember']);
        Route::post('organisations/{uuid}/switch', [OrganisationController::class, 'switch']);
        Route::get('organisations/{uuid}/activity', [OrganisationController::class, 'activity']);
        Route::post('invitations/{token}/accept', [OrganisationController::class, 'accept']);

        Route::get('api-keys', [DeveloperController::class, 'keys']);
        Route::post('api-keys', [DeveloperController::class, 'createKey']);
        Route::delete('api-keys/{uuid}', [DeveloperController::class, 'revokeKey']);
        Route::get('webhooks', [DeveloperController::class, 'webhooks']);
        Route::post('webhooks', [DeveloperController::class, 'createWebhook']);
        Route::delete('webhooks/{uuid}', [DeveloperController::class, 'deleteWebhook']);
        Route::post('webhooks/{uuid}/test', [DeveloperController::class, 'testWebhook'])->middleware('throttle:10,1');

        Route::get('billing', [BillingController::class, 'show']);
        Route::post('billing/checkout', [BillingController::class, 'checkout'])->middleware('throttle:10,1');
        Route::get('billing/quote', [BillingController::class, 'quote']);
        Route::post('billing/credits', [BillingController::class, 'credits'])->middleware('throttle:10,1');
        Route::post('billing/cancel', [BillingController::class, 'cancel']);
        Route::post('billing/resume', [BillingController::class, 'resume']);
        Route::get('billing/invoices/{uuid}', [BillingController::class, 'invoice']);

        Route::get('signature-requests', [SignatureController::class, 'index']);
        Route::post('signature-requests', [SignatureController::class, 'store'])->middleware('throttle:20,60');
        Route::get('signature-requests/{uuid}', [SignatureController::class, 'show']);
        Route::post('signature-requests/{uuid}/cancel', [SignatureController::class, 'cancel']);

        Route::get('support-tickets', [SupportController::class, 'index']);
        Route::post('support-tickets', [SupportController::class, 'store'])->middleware('throttle:10,60');
        Route::get('support-tickets/{uuid}', [SupportController::class, 'show']);
        Route::post('support-tickets/{uuid}/messages', [SupportController::class, 'reply']);

        Route::prefix('admin')->middleware('role:support,admin,super_admin')->group(function () {
            Route::get('support-tickets', [AdminController::class, 'tickets']);
            Route::get('support-tickets/{uuid}', [AdminController::class, 'ticket']);
            Route::patch('support-tickets/{uuid}', [AdminController::class, 'updateTicket']);
            Route::post('support-tickets/{uuid}/messages', [AdminController::class, 'replyTicket']);
        });
        Route::prefix('admin')->middleware('role:admin,super_admin')->group(function () {
            Route::get('stats', [AdminController::class, 'stats']);
            Route::get('users', [AdminController::class, 'users']);
            Route::patch('users/{id}', [AdminController::class, 'updateUser'])->whereNumber('id');
            Route::get('organisations', [AdminController::class, 'organisations']);
            Route::get('jobs', [AdminController::class, 'jobs']);
            Route::post('jobs/{uuid}/retry', [AdminController::class, 'retryJob']);
            Route::get('queue', [AdminController::class, 'queue']);
            Route::get('tools', [AdminController::class, 'tools']);
            Route::patch('tools/{slug}', [AdminController::class, 'updateTool']);
            Route::get('plans', [AdminController::class, 'plans']);
            Route::patch('plans/{slug}', [AdminController::class, 'updatePlan']);
            Route::get('settings', [AdminController::class, 'settings']);
            Route::put('settings', [AdminController::class, 'updateSettings']);
            Route::get('ai-providers', [AdminController::class, 'aiProviders']);
            Route::post('ai-providers', [AdminController::class, 'saveAiProvider']);
            Route::patch('ai-providers/{id}', [AdminController::class, 'saveAiProvider'])->whereNumber('id');
            Route::delete('ai-providers/{id}', [AdminController::class, 'deleteAiProvider'])->whereNumber('id');
            Route::get('audit-logs', [AdminController::class, 'auditLogs']);
            Route::get('payments', [AdminController::class, 'payments']);
            Route::get('announcements', [AdminController::class, 'announcements']);
            Route::post('announcements', [AdminController::class, 'saveAnnouncement']);
            Route::patch('announcements/{id}', [AdminController::class, 'saveAnnouncement'])->whereNumber('id');
            Route::delete('announcements/{id}', [AdminController::class, 'deleteAnnouncement'])->whereNumber('id');
        });
    });
});

/*
| Public developer API — API key auth, per-plan rate limits, request logging.
*/
Route::prefix('public/v1')->group(function () {
    Route::get('openapi.json', [PublicApiController::class, 'openapi']);
    Route::middleware(AuthenticateApiKey::class)->group(function () {
        Route::get('tools', [PublicApiController::class, 'tools']);
        Route::post('files', [PublicApiController::class, 'upload']);
        Route::get('files/{uuid}', [PublicApiController::class, 'file']);
        Route::delete('files/{uuid}', [PublicApiController::class, 'deleteFile']);
        Route::post('jobs', [PublicApiController::class, 'createJob']);
        Route::get('jobs/{uuid}', [PublicApiController::class, 'job']);
        Route::get('jobs/{uuid}/outputs/{fileUuid}', [PublicApiController::class, 'output']);
        Route::get('usage', [PublicApiController::class, 'usage']);
    });
});
