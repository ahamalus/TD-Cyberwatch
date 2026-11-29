<?php

namespace Tests\Feature;

use App\Models\StoredFile;
use Illuminate\Foundation\Testing\RefreshDatabase;
use Illuminate\Http\UploadedFile;
use Tests\TestCase;

class FileSecurityTest extends TestCase
{
    use RefreshDatabase;

    protected function setUp(): void
    {
        parent::setUp();
        $this->seedPlans();
    }

    public function test_upload_detects_real_type_hashes_and_stores_privately(): void
    {
        $u = $this->makeUser();
        $r = $this->actingAs($u)->post('/api/v1/files', ['file' => $this->pdfUpload('report.pdf')], ['Accept' => 'application/json'])
            ->assertCreated()->assertJsonPath('data.format', 'pdf')->assertJsonPath('data.extension_mismatch', false);
        $f = StoredFile::where('uuid', $r->json('data.uuid'))->first();
        $this->assertFileExists($f->absolutePath());
        $this->assertSame(hash_file('sha256', $f->absolutePath()), $r->json('data.sha256'));
        $this->assertStringNotContainsString('report', $f->storage_path, 'storage path must not contain user-controlled names');
        $this->assertStringStartsWith(realpath(config('metastudio.processing.storage_root')), realpath($f->absolutePath()));
        $this->assertStringNotContainsString(storage_path('app/public'), $f->absolutePath());
    }

    public function test_executable_disguised_as_pdf_is_rejected(): void
    {
        $u = $this->makeUser();
        $fake = UploadedFile::fake()->createWithContent('invoice.pdf', "MZ\x90\x00\x03\x00\x00\x00 this is a PE file");
        $this->actingAs($u)->post('/api/v1/files', ['file' => $fake], ['Accept' => 'application/json'])->assertStatus(415)->assertJsonPath('code', 'unsupported_format');
        $script = UploadedFile::fake()->createWithContent('notes.txt', "#!/bin/sh\nrm -rf /\n");
        $this->actingAs($u)->post('/api/v1/files', ['file' => $script], ['Accept' => 'application/json'])->assertStatus(415);
    }

    public function test_extension_mismatch_flagged_and_malicious_filename_sanitised(): void
    {
        $u = $this->makeUser();
        $r = $this->actingAs($u)->post('/api/v1/files', ['file' => $this->pngUpload('../../etc/passwd<script>.pdf')], ['Accept' => 'application/json'])->assertCreated();
        $this->assertTrue($r->json('data.extension_mismatch'));
        $this->assertSame('png', $r->json('data.format'));
        $this->assertStringNotContainsString('/', $r->json('data.name'));
        $this->assertStringNotContainsString('<', $r->json('data.name'));
    }

    public function test_plan_file_size_limit_enforced(): void
    {
        $u = $this->makeUser();  // free: 25 MB
        $big = UploadedFile::fake()->create('big.pdf', 26 * 1024, 'application/pdf');
        $this->actingAs($u)->post('/api/v1/files', ['file' => $big], ['Accept' => 'application/json'])->assertStatus(413)->assertJsonPath('code', 'file_too_large');
    }

    public function test_tenant_isolation_between_users(): void
    {
        $alice = $this->makeUser();
        $bob = $this->makeUser();
        $uuid = $this->actingAs($alice)->post('/api/v1/files', ['file' => $this->pdfUpload()], ['Accept' => 'application/json'])->json('data.uuid');
        $this->actingAs($bob)->getJson("/api/v1/files/$uuid")->assertNotFound();
        $this->actingAs($bob)->getJson("/api/v1/files/$uuid/preview")->assertNotFound();
        $this->actingAs($bob)->postJson("/api/v1/files/$uuid/download-link")->assertNotFound();
        $this->actingAs($bob)->deleteJson("/api/v1/files/$uuid")->assertNotFound();
        $this->actingAs($bob)->postJson('/api/v1/jobs', ['tool' => 'compress-pdf', 'files' => [$uuid]])->assertNotFound();
        $this->assertSame(0, count($this->actingAs($bob)->getJson('/api/v1/files')->json('data')));
    }

    public function test_signed_download_links_expire_and_cannot_be_tampered(): void
    {
        $u = $this->makeUser();
        $uuid = $this->actingAs($u)->post('/api/v1/files', ['file' => $this->pdfUpload()], ['Accept' => 'application/json'])->json('data.uuid');
        $url = $this->postJson("/api/v1/files/$uuid/download-link")->assertOk()->json('url');
        $this->app['auth']->forgetGuards();
        $this->get($url)->assertOk()->assertHeader('X-Content-Type-Options', 'nosniff');
        $this->get(str_replace($uuid, '00000000-0000-0000-0000-000000000000', $url))->assertStatus(403);
        $this->travel(16)->minutes();
        $this->get($url)->assertStatus(403);
    }

    public function test_preview_is_sandboxed(): void
    {
        $u = $this->makeUser();
        $uuid = $this->actingAs($u)->post('/api/v1/files', ['file' => $this->pdfUpload()], ['Accept' => 'application/json'])->json('data.uuid');
        $r = $this->get("/api/v1/files/$uuid/preview")->assertOk();
        $this->assertStringContainsString('sandbox', $r->headers->get('Content-Security-Policy'));
        $this->assertSame('application/pdf', $r->headers->get('Content-Type'));
    }

    public function test_delete_purges_storage(): void
    {
        $u = $this->makeUser();
        $uuid = $this->actingAs($u)->post('/api/v1/files', ['file' => $this->pdfUpload()], ['Accept' => 'application/json'])->json('data.uuid');
        $path = StoredFile::where('uuid', $uuid)->first()->absolutePath();
        $this->deleteJson("/api/v1/files/$uuid")->assertNoContent();
        $this->assertFileDoesNotExist($path);
    }

    public function test_retention_purge_command_deletes_expired_files(): void
    {
        $u = $this->makeUser();
        $uuid = $this->actingAs($u)->post('/api/v1/files', ['file' => $this->pdfUpload()], ['Accept' => 'application/json'])->json('data.uuid');
        $f = StoredFile::where('uuid', $uuid)->first();
        $this->travel(3)->hours(); // free retention: 2 h
        $this->artisan('metastudio:purge-expired')->assertSuccessful();
        $this->assertFileDoesNotExist($f->absolutePath());
        $this->assertSoftDeleted('files', ['id' => $f->id]);
    }

    public function test_security_headers_present(): void
    {
        $r = $this->getJson('/api/v1/tools')->assertOk();
        $r->assertHeader('X-Frame-Options', 'DENY')->assertHeader('X-Content-Type-Options', 'nosniff');
    }
}
