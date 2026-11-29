<?php

namespace App\Http\Controllers\Api\V1;

use App\Exceptions\ApiException;
use App\Http\Controllers\Controller;
use App\Http\Present;
use App\Models\AuditLog;
use App\Models\Signature;
use App\Models\SignatureRequest;
use App\Models\SignatureRequestSigner;
use App\Models\StoredFile;
use App\Notifications\SignatureRequested;
use App\Services\AuditLogger;
use App\Services\ProcessingClient;
use App\Services\FileIngestService;
use App\Services\WebhookDispatcher;
use Illuminate\Http\Request;
use Illuminate\Support\Facades\Notification;
use Illuminate\Support\Str;

/**
 * Signature request workflow (electronic signatures). Each signer signs the latest version in order (sequential)
 * or independently; every action is recorded in the audit trail with IP, user agent, time and document hashes.
 */
class SignatureController extends Controller
{
    public function index(Request $request)
    {
        return response()->json(['data' => SignatureRequest::where('owner_id', $request->user()->id)->with('signers')->latest('id')->limit(100)->get()
            ->map(fn ($r) => $this->present($r, false))]);
    }

    public function store(Request $request)
    {
        $data = $request->validate(['file' => ['required', 'uuid'], 'title' => ['required', 'string', 'max:200'], 'message' => ['nullable', 'string', 'max:2000'],
            'sequential' => ['boolean'], 'expires_in_days' => ['nullable', 'integer', 'min:1', 'max:90'],
            'signers' => ['required', 'array', 'min:1', 'max:20'], 'signers.*.name' => ['required', 'string', 'max:120'], 'signers.*.email' => ['required', 'email']]);
        $file = StoredFile::visibleTo($request->user())->where('uuid', $data['file'])->first() ?? throw new ApiException('File not found.', 'not_found', 404);
        if ($file->detected_format !== 'pdf') {
            throw new ApiException('Signature requests require a PDF document.', 'unsupported_format', 415);
        }
        $file->update(['expires_at' => now()->addDays(($data['expires_in_days'] ?? 30) + 30)]); // keep the document for the workflow
        $req = SignatureRequest::create(['owner_id' => $request->user()->id, 'organisation_id' => $request->user()->current_organisation_id,
            'file_id' => $file->id, 'current_file_id' => $file->id, 'title' => strip_tags($data['title']), 'message' => strip_tags((string) ($data['message'] ?? '')),
            'sequential' => $data['sequential'] ?? true, 'status' => 'pending', 'expires_at' => now()->addDays($data['expires_in_days'] ?? 30)]);
        $tokens = [];
        foreach (array_values($data['signers']) as $i => $s) {
            $token = Str::random(48);
            $signer = $req->signers()->create(['name' => strip_tags($s['name']), 'email' => Str::lower($s['email']), 'order' => $i + 1,
                'token_hash' => hash('sha256', $token)]);
            $tokens[$signer->id] = $token;
        }
        AuditLogger::log('signature.request_created', $req, ['signers' => count($tokens), 'document_sha256' => $file->sha256]);
        $this->notifyNext($req->fresh('signers'), $tokens);

        return response()->json(['data' => $this->present($req->fresh('signers'))], 201);
    }

    public function show(Request $request, string $uuid)
    {
        $req = SignatureRequest::where('uuid', $uuid)->where('owner_id', $request->user()->id)->with('signers', 'currentFile')->firstOrFail();

        return response()->json(['data' => $this->present($req)]);
    }

    public function cancel(Request $request, string $uuid)
    {
        $req = SignatureRequest::where('uuid', $uuid)->where('owner_id', $request->user()->id)->firstOrFail();
        if ($req->status !== 'pending') {
            throw new ApiException('Only pending requests can be cancelled.', 'conflict', 409);
        }
        $req->update(['status' => 'cancelled']);
        AuditLogger::log('signature.request_cancelled', $req);

        return response()->json(['data' => $this->present($req->fresh('signers'))]);
    }

    // ---------------------------------------------------------------- public signer endpoints
    public function signerView(Request $request, string $token)
    {
        [$signer, $req] = $this->resolve($token);
        if (! $signer->viewed_at) {
            $signer->update(['viewed_at' => now(), 'status' => $signer->status === 'pending' ? 'viewed' : $signer->status]);
            AuditLogger::log('signature.viewed', $req, ['signer' => $signer->email, 'ip' => $request->ip()], $req->owner);
        }

        return response()->json(['title' => $req->title, 'message' => $req->message, 'status' => $req->status,
            'signer' => ['name' => $signer->name, 'email' => $signer->email, 'status' => $signer->status],
            'your_turn' => $this->isTurn($req, $signer), 'document_url' => "/api/v1/sign/{$token}/document",
            'notice' => 'This is an electronic signature. By signing you agree that your typed or drawn signature represents your intent to sign this document.']);
    }

    public function signerDocument(string $token)
    {
        [, $req] = $this->resolve($token);
        $file = $req->currentFile ?? $req->file;

        return response()->file($file->absolutePath(), ['Content-Type' => 'application/pdf', 'Content-Disposition' => 'inline; filename="document.pdf"',
            'X-Content-Type-Options' => 'nosniff', 'Cache-Control' => 'private, no-store']);
    }

    public function sign(Request $request, string $token, ProcessingClient $client, FileIngestService $files)
    {
        $data = $request->validate(['consent' => ['accepted'], 'typed_name' => ['nullable', 'string', 'max:120'],
            'signature_image' => ['nullable', 'string', 'max:2000000'], 'page' => ['nullable', 'integer', 'min:-1'],
            'rect' => ['nullable', 'array', 'size:4'], 'rect.*' => ['numeric']]);
        [$signer, $req] = $this->resolve($token);
        if ($signer->status === 'signed') {
            throw new ApiException('You have already signed this document.', 'conflict', 409);
        }
        if (! $this->isTurn($req, $signer)) {
            throw new ApiException('It is not your turn to sign yet. You will be emailed when it is.', 'conflict', 409);
        }
        $doc = $req->currentFile ?? $req->file;
        $inputs = [['path' => $doc->sharedPath(), 'name' => $doc->original_name]];
        $tmpRel = null;
        if (! empty($data['signature_image'])) {
            if (! preg_match('#^data:image/png;base64,([A-Za-z0-9+/=]+)$#', $data['signature_image'], $m)) {
                throw new ApiException('The signature image must be a PNG.', 'validation_failed', 422);
            }
            $png = base64_decode($m[1], true);
            if ($png === false || ! str_starts_with($png, "\x89PNG")) {
                throw new ApiException('The signature image is invalid.', 'validation_failed', 422);
            }
            $tmpRel = 'signatures/'.Str::uuid().'.png';
            $abs = rtrim(config('metastudio.processing.storage_root'), '/').'/'.$tmpRel;
            @mkdir(dirname($abs), 0750, true);
            file_put_contents($abs, $png);
            $inputs[] = ['path' => $tmpRel, 'name' => 'signature.png'];
        }
        $placement = ['page' => $data['page'] ?? -1, 'rect' => $data['rect'] ?? null];
        $job = \App\Models\ProcessingJob::create(['user_id' => $req->owner_id, 'organisation_id' => $req->organisation_id, 'tool_slug' => 'sign-pdf',
            'operation' => 'pdf.sign_electronic', 'status' => 'processing', 'source' => 'signature', 'started_at' => now(),
            'params' => ['signer_name' => $signer->name], 'expires_at' => $req->expires_at?->copy()->addDays(30)]);
        $job->inputs()->attach($doc->id, ['position' => 0]);
        $res = $client->run('pdf.sign_electronic', $inputs, ['signer_name' => $signer->name, 'typed_text' => $data['typed_name'] ?? null,
            'placements' => [$placement]], 'results/signatures/'.$req->uuid.'/'.$signer->id);
        if ($tmpRel) {
            @unlink(rtrim(config('metastudio.processing.storage_root'), '/').'/'.$tmpRel);
        }
        if (! $res['ok']) {
            $job->update(['status' => 'failed', 'error_code' => $res['body']['error']['code'] ?? 'engine_error', 'error_message' => $res['body']['error']['message'] ?? null, 'finished_at' => now()]);
            throw new ApiException($res['body']['error']['message'] ?? 'Signing failed.', 'processing_failed', 502);
        }
        $signed = $files->registerOutput($res['body']['outputs'][0], $job, $req->file);
        $job->update(['status' => 'completed', 'progress' => 100, 'finished_at' => now(), 'result_data' => $res['body']['data']]);
        Signature::create(['signature_request_signer_id' => $signer->id, 'file_id' => $signed->id, 'processing_job_id' => $job->id, 'type' => 'electronic',
            'method' => isset($tmpRel) ? 'drawn' : 'typed', 'signer_name' => $signer->name, 'signer_email' => $signer->email,
            'document_sha256_before' => $doc->sha256, 'document_sha256_after' => $signed->sha256, 'ip' => $request->ip(), 'signed_at' => now()]);
        $signer->update(['status' => 'signed', 'signed_at' => now(), 'ip' => $request->ip(), 'user_agent' => mb_substr((string) $request->userAgent(), 0, 255), 'placement' => $placement]);
        $req->update(['current_file_id' => $signed->id]);
        AuditLogger::log('signature.signed', $req, ['signer' => $signer->email, 'ip' => $request->ip(), 'before' => $doc->sha256, 'after' => $signed->sha256], $req->owner);

        $req->refresh()->load('signers');
        if ($req->signers->every(fn ($s) => $s->status === 'signed')) {
            $req->update(['status' => 'completed', 'completed_at' => now()]);
            AuditLogger::log('signature.completed', $req, ['final_sha256' => $signed->sha256], $req->owner);
            app(WebhookDispatcher::class)->dispatch($req->owner, 'signature.completed', ['request_uuid' => $req->uuid, 'file_uuid' => $signed->uuid]);
        } else {
            $this->notifyNext($req, null);
        }

        return response()->json(['message' => 'Thank you — your signature has been applied.', 'status' => $req->status]);
    }

    public function decline(Request $request, string $token)
    {
        $data = $request->validate(['reason' => ['nullable', 'string', 'max:1000']]);
        [$signer, $req] = $this->resolve($token);
        $signer->update(['status' => 'declined', 'decline_reason' => strip_tags((string) ($data['reason'] ?? ''))]);
        $req->update(['status' => 'declined']);
        AuditLogger::log('signature.declined', $req, ['signer' => $signer->email, 'ip' => $request->ip()], $req->owner);

        return response()->json(['message' => 'You declined to sign. The sender has been notified.']);
    }

    private function resolve(string $token): array
    {
        $signer = SignatureRequestSigner::where('token_hash', hash('sha256', $token))->first() ?? throw new ApiException('This signing link is invalid.', 'invalid_token', 404);
        $req = $signer->request()->with('signers', 'file', 'currentFile', 'owner')->first();
        if ($req->status === 'pending' && $req->expires_at?->isPast()) {
            $req->update(['status' => 'expired']);
        }
        if (in_array($req->status, ['cancelled', 'expired', 'declined'], true)) {
            throw new ApiException("This signature request has been {$req->status}.", 'gone', 410);
        }

        return [$signer, $req];
    }

    private function isTurn(SignatureRequest $req, SignatureRequestSigner $signer): bool
    {
        if (! $req->sequential) {
            return $signer->status !== 'signed';
        }
        $next = $req->signers->first(fn ($s) => $s->status !== 'signed');

        return $next?->id === $signer->id;
    }

    /** Email the next signer(s). New tokens are only known at creation; later reminders re-issue a token. */
    private function notifyNext(SignatureRequest $req, ?array $tokens): void
    {
        $targets = $req->sequential ? collect([$req->signers->first(fn ($s) => $s->status !== 'signed')])->filter() : $req->signers->where('status', '!=', 'signed');
        foreach ($targets as $s) {
            $token = $tokens[$s->id] ?? null;
            if (! $token) {
                $token = Str::random(48);
                $s->update(['token_hash' => hash('sha256', $token)]);
            }
            Notification::route('mail', $s->email)->notify(new SignatureRequested($req, $s, $token));
        }
    }

    private function present(SignatureRequest $r, bool $detail = true): array
    {
        $out = ['uuid' => $r->uuid, 'title' => $r->title, 'status' => $r->status, 'sequential' => $r->sequential,
            'expires_at' => $r->expires_at, 'completed_at' => $r->completed_at, 'created_at' => $r->created_at,
            'signers' => $r->signers->map(fn ($s) => ['name' => $s->name, 'email' => $s->email, 'order' => $s->order, 'status' => $s->status,
                'viewed_at' => $s->viewed_at, 'signed_at' => $s->signed_at, 'decline_reason' => $s->decline_reason])];
        if ($detail) {
            $out['message'] = $r->message;
            $out['document'] = $r->currentFile ? Present::file($r->currentFile) : null;
            $out['audit_trail'] = AuditLog::where('subject_type', 'SignatureRequest')->where('subject_id', $r->uuid)->with('user:id,name')->orderBy('id')
                ->get()->map(fn ($a) => ['action' => $a->action, 'event' => $a->action, 'actor' => $a->context['signer'] ?? $a->user?->name,
                    'ip' => $a->ip, 'details' => $a->context, 'context' => $a->context, 'created_at' => $a->created_at]);
        }

        return $out;
    }
}
