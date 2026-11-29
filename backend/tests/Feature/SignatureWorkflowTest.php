<?php

namespace Tests\Feature;

use App\Models\SignatureRequest;
use App\Notifications\SignatureRequested;
use Illuminate\Foundation\Testing\RefreshDatabase;
use Illuminate\Support\Facades\Http;
use Illuminate\Support\Facades\Notification;
use Tests\TestCase;

class SignatureWorkflowTest extends TestCase
{
    use RefreshDatabase;

    public function test_sequential_signing_with_audit_trail(): void
    {
        $this->seedPlans();
        Notification::fake();
        $root = config('metastudio.processing.storage_root');
        Http::fake(['127.0.0.1:8199/v1/run' => function ($req) use ($root) {
            $out = $req['output_dir'].'/signed.pdf';
            @mkdir($root.'/'.$req['output_dir'], 0777, true);
            $content = "%PDF-1.4\n% signed by ".data_get($req->data(), 'params.signer_name')."\n%%EOF\n";
            file_put_contents($root.'/'.$out, $content);

            return Http::response(['ok' => true, 'data' => ['type' => 'electronic'], 'warnings' => [], 'duration_ms' => 5,
                'outputs' => [['path' => $out, 'name' => 'signed.pdf', 'role' => 'result', 'mime' => 'application/pdf', 'format' => 'pdf',
                    'size' => strlen($content), 'sha256' => hash('sha256', $content)]]]);
        }]);
        $owner = $this->makeUser();
        $file = $this->actingAs($owner)->post('/api/v1/files', ['file' => $this->pdfUpload()], ['Accept' => 'application/json'])->json('data.uuid');
        $req = $this->postJson('/api/v1/signature-requests', ['file' => $file, 'title' => 'NDA', 'sequential' => true,
            'signers' => [['name' => 'Ann', 'email' => 'ann@example.com'], ['name' => 'Ben', 'email' => 'ben@example.com']]])->assertCreated()->json('data.uuid');
        $tokens = [];
        Notification::assertSentOnDemand(SignatureRequested::class, function ($n) use (&$tokens) {
            $tokens[$n->signer->email] = $n->token;

            return true;
        });
        $this->assertArrayHasKey('ann@example.com', $tokens);
        $this->assertArrayNotHasKey('ben@example.com', $tokens, 'sequential: only the first signer is notified');
        $this->app['auth']->forgetGuards();

        $this->getJson('/api/v1/sign/invalid-token')->assertNotFound();
        $this->getJson('/api/v1/sign/'.$tokens['ann@example.com'])->assertOk()->assertJsonPath('your_turn', true);
        $this->postJson('/api/v1/sign/'.$tokens['ann@example.com'], ['consent' => false])->assertStatus(422);
        $this->postJson('/api/v1/sign/'.$tokens['ann@example.com'], ['consent' => true, 'typed_name' => 'Ann'])->assertOk();
        $this->postJson('/api/v1/sign/'.$tokens['ann@example.com'], ['consent' => true])->assertStatus(409);

        Notification::assertSentOnDemand(SignatureRequested::class, function ($n) use (&$tokens) {
            if ($n->signer->email === 'ben@example.com') {
                $tokens['ben@example.com'] = $n->token;
            }

            return true;
        });
        $png = 'data:image/png;base64,'.base64_encode((function () { $i = imagecreatetruecolor(5, 5); ob_start(); imagepng($i); return ob_get_clean(); })());
        $this->postJson('/api/v1/sign/'.$tokens['ben@example.com'], ['consent' => true, 'signature_image' => $png])->assertOk()->assertJsonPath('status', 'completed');

        $sr = SignatureRequest::where('uuid', $req)->first();
        $this->assertSame('completed', $sr->status);
        $detail = $this->signIn($owner)->getJson("/api/v1/signature-requests/$req")->assertOk();
        $actions = collect($detail->json('data.audit_trail'))->pluck('action')->all();
        $this->assertSame('signature.request_created', $actions[0]);
        $this->assertSame(2, count(array_keys($actions, 'signature.signed')));
        $this->assertSame('signature.completed', end($actions));
        $this->assertContains('signature.viewed', $actions);
        $this->assertNotSame($detail->json('data.document.sha256'), \App\Models\StoredFile::where('uuid', $file)->value('sha256'));
    }
}
