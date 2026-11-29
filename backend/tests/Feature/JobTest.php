<?php

namespace Tests\Feature;

use App\Jobs\RunProcessingJob;
use App\Models\ProcessingJob;
use App\Models\ProcessingTool;
use Illuminate\Foundation\Testing\RefreshDatabase;
use Illuminate\Support\Facades\Cache;
use Illuminate\Support\Facades\Http;
use Illuminate\Support\Facades\Queue;
use Tests\TestCase;

class JobTest extends TestCase
{
    use RefreshDatabase;

    protected function setUp(): void
    {
        parent::setUp();
        $this->seedPlans();
    }

    private function upload($user, $file = null): string
    {
        return $this->actingAs($user)->post('/api/v1/files', ['file' => $file ?? $this->pdfUpload()], ['Accept' => 'application/json'])->json('data.uuid');
    }

    public function test_tool_registry_lists_tools_with_plan_access(): void
    {
        $r = $this->getJson('/api/v1/tools')->assertOk();
        $this->assertGreaterThan(90, count($r->json('tools')));
        $tools = collect($r->json('tools'))->keyBy('slug');
        $this->assertTrue($tools['compress-pdf']['allowed']);
        $this->assertFalse($tools['ocr-pdf']['allowed']);
        $this->assertArrayNotHasKey('operation', $tools['compress-pdf'], 'internal operation names are not exposed');
    }

    public function test_every_registry_operation_exists_in_processing_service(): void
    {
        $ops = [];
        foreach (glob(base_path('../processing/app/ops/*.py')) as $f) {
            preg_match_all('/@op\("([a-z_.]+)"/', file_get_contents($f), $m);
            $ops = array_merge($ops, $m[1]);
        }
        $this->assertNotEmpty($ops);
        foreach (array_merge(config('tools.tools'), config('tools.internal')) as $slug => $t) {
            $this->assertContains($t['operation'], $ops, "Tool $slug maps to missing operation {$t['operation']}");
        }
    }

    public function test_job_is_queued_with_secrets_stripped_from_storage(): void
    {
        Queue::fake();
        $u = $this->makeUser();
        $uuid = $this->upload($u);
        $r = $this->postJson('/api/v1/jobs', ['tool' => 'protect-pdf', 'files' => [$uuid],
            'params' => ['user_password' => 'hunter22', 'owner_password' => 'owner999', 'bogus' => 'dropped']])->assertStatus(202);
        $r->assertJsonPath('data.status', 'queued');
        $job = ProcessingJob::where('uuid', $r->json('data.uuid'))->first();
        $this->assertArrayNotHasKey('user_password', $job->params);
        $this->assertArrayNotHasKey('bogus', $job->params);
        $this->assertStringNotContainsString('hunter22', json_encode($job->getAttributes()));
        Queue::assertPushed(RunProcessingJob::class, fn ($j) => $j->params['user_password'] === 'hunter22' && $j instanceof \Illuminate\Contracts\Queue\ShouldBeEncrypted);
    }

    public function test_plan_gating_quota_and_format_checks(): void
    {
        Queue::fake();
        $u = $this->makeUser('free', 500);
        $uuid = $this->upload($u);
        $this->postJson('/api/v1/jobs', ['tool' => 'ocr-pdf', 'files' => [$uuid]])->assertStatus(403)->assertJsonPath('code', 'plan_required')
            ->assertJsonPath('required_plan', 'professional');
        $this->postJson('/api/v1/jobs', ['tool' => 'compress-image', 'files' => [$uuid]])->assertStatus(415);
        $this->postJson('/api/v1/jobs', ['tool' => 'merge-pdf', 'files' => [$uuid]])->assertStatus(422);
        $this->postJson('/api/v1/jobs', ['tool' => 'nope', 'files' => [$uuid]])->assertStatus(404);
        $this->postJson('/api/v1/jobs', ['tool' => 'rotate-pdf', 'files' => [$uuid], 'params' => ['angle' => 45]])->assertStatus(422);

        $poor = $this->makeUser('free', 0);
        $this->postJson('/api/v1/jobs', ['tool' => 'compress-pdf', 'files' => [$this->upload($poor)]])->assertStatus(429)->assertJsonPath('code', 'quota_exceeded');
    }

    public function test_daily_quota_enforced(): void
    {
        Queue::fake();
        $u = $this->makeUser('free', 1000);
        $uuid = $this->upload($u);
        for ($i = 0; $i < 25; $i++) {
            $this->postJson('/api/v1/jobs', ['tool' => 'compress-pdf', 'files' => [$uuid]])->assertStatus(202);
        }
        $this->postJson('/api/v1/jobs', ['tool' => 'compress-pdf', 'files' => [$uuid]])->assertStatus(429)->assertJsonPath('code', 'quota_exceeded');
    }

    public function test_disabled_tool_unavailable(): void
    {
        ProcessingTool::create(['slug' => 'compress-pdf', 'enabled' => false]);
        Cache::forget('tool-overrides');
        $u = $this->makeUser();
        $this->postJson('/api/v1/jobs', ['tool' => 'compress-pdf', 'files' => [$this->upload($u)]])->assertStatus(503)->assertJsonPath('code', 'tool_unavailable');
    }

    public function test_worker_success_registers_outputs_charges_credits_and_versions(): void
    {
        $u = $this->makeUser('free', 50);
        $uuid = $this->upload($u);
        $root = config('metastudio.processing.storage_root');
        Http::fake(['127.0.0.1:8199/v1/run' => function ($request) use ($root) {
            $out = $request['output_dir'].'/doc.pdf';
            @mkdir($root.'/'.$request['output_dir'], 0777, true);
            file_put_contents($root.'/'.$out, "%PDF-1.4\n%%EOF\n");

            return Http::response(['ok' => true, 'operation' => 'pdf.rotate', 'data' => ['rotated' => 1, 'angle' => 90],
                'outputs' => [['path' => $out, 'name' => 'doc.pdf', 'role' => 'result', 'mime' => 'application/pdf', 'format' => 'pdf',
                    'size' => 14, 'sha256' => hash('sha256', "%PDF-1.4\n%%EOF\n")]], 'warnings' => [], 'duration_ms' => 12]);
        }]);
        $r = $this->postJson('/api/v1/jobs', ['tool' => 'rotate-pdf', 'files' => [$uuid], 'params' => ['angle' => 90]])->assertStatus(202);
        $job = $this->getJson('/api/v1/jobs/'.$r->json('data.uuid'))->assertOk();
        $job->assertJsonPath('data.status', 'completed')->assertJsonPath('data.result.angle', 90)->assertJsonPath('data.credits_charged', 1);
        $this->assertCount(1, $job->json('data.outputs'));
        $this->assertSame(49, app(\App\Services\CreditService::class)->balance($u));
        $this->getJson("/api/v1/files/$uuid")->assertJsonPath('data.versions.0.version', 1);
        Http::assertSent(fn ($req) => $req->hasHeader('Authorization', 'Bearer test-token'));
    }

    public function test_worker_classified_error_fails_without_charge(): void
    {
        $u = $this->makeUser('free', 50);
        $uuid = $this->upload($u);
        Http::fake(['127.0.0.1:8199/v1/run' => Http::response(['ok' => false, 'error' => ['code' => 'password_required',
            'message' => 'This PDF is password-protected.']], 422)]);
        $r = $this->postJson('/api/v1/jobs', ['tool' => 'compress-pdf', 'files' => [$uuid]]);
        $this->getJson('/api/v1/jobs/'.$r->json('data.uuid'))->assertJsonPath('data.status', 'failed')
            ->assertJsonPath('data.error.code', 'password_required');
        $this->assertSame(50, app(\App\Services\CreditService::class)->balance($u));
    }

    public function test_output_path_escape_is_refused(): void
    {
        $u = $this->makeUser('free', 50);
        $uuid = $this->upload($u);
        Http::fake(['127.0.0.1:8199/v1/run' => Http::response(['ok' => true, 'data' => [], 'warnings' => [], 'duration_ms' => 1,
            'outputs' => [['path' => '../../../../etc/passwd', 'name' => 'x', 'mime' => 'text/plain', 'format' => 'txt', 'size' => 1, 'sha256' => str_repeat('0', 64)]]])]);
        $r = $this->postJson('/api/v1/jobs', ['tool' => 'compress-pdf', 'files' => [$uuid]]);
        $this->getJson('/api/v1/jobs/'.$r->json('data.uuid'))->assertJsonPath('data.status', 'failed')->assertJsonPath('data.error.code', 'storage_error');
    }

    public function test_cancel_and_retry_rules(): void
    {
        Queue::fake();
        $u = $this->makeUser();
        $r = $this->postJson('/api/v1/jobs', ['tool' => 'compress-pdf', 'files' => [$this->upload($u)]]);
        $uuid = $r->json('data.uuid');
        $this->postJson("/api/v1/jobs/$uuid/retry")->assertStatus(409);
        $this->postJson("/api/v1/jobs/$uuid/cancel")->assertOk()->assertJsonPath('data.status', 'cancelled');
        $this->postJson("/api/v1/jobs/$uuid/cancel")->assertStatus(409);
    }

    public function test_batch_creates_one_job_per_file_and_respects_plan_size(): void
    {
        Queue::fake();
        $free = $this->makeUser('free');
        $a = $this->upload($free);
        $b = $this->upload($free);
        $this->postJson('/api/v1/batches', ['tool' => 'compress-pdf', 'files' => [$a, $b]])->assertStatus(403)->assertJsonPath('code', 'plan_required');

        $pro = $this->makeUser('starter', 1000);
        $files = [$this->upload($pro), $this->upload($pro), $this->upload($pro, $this->pngUpload())];
        $r = $this->postJson('/api/v1/batches', ['tool' => 'compress-pdf', 'files' => $files])->assertStatus(202);
        $r->assertJsonPath('data.total_jobs', 3)->assertJsonPath('data.failed_jobs', 1);  // PNG incompatible, explained
        $failed = collect($r->json('data.jobs'))->firstWhere('status', 'failed');
        $this->assertSame('unsupported_format', $failed['error']['code']);
        $this->postJson('/api/v1/batches/'.$r->json('data.uuid').'/cancel')->assertOk()->assertJsonPath('data.status', 'failed');
    }
}
