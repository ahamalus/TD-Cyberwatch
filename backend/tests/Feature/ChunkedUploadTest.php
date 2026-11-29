<?php

namespace Tests\Feature;

use App\Models\StoredFile;
use App\Services\ChunkedUploadService;
use Illuminate\Foundation\Testing\RefreshDatabase;
use Tests\TestCase;

class ChunkedUploadTest extends TestCase
{
    use RefreshDatabase;

    protected function setUp(): void
    {
        parent::setUp();
        $this->seedPlans();
    }

    private function putChunk(string $id, int $i, string $bytes)
    {
        return $this->call('PUT', "/api/v1/uploads/$id/chunks/$i", [], [], [], ['CONTENT_TYPE' => 'application/octet-stream', 'HTTP_ACCEPT' => 'application/json'], $bytes);
    }

    public function test_resumable_out_of_order_upload_assembles_and_ingests(): void
    {
        $u = $this->makeUser('starter');
        // a real PDF padded to span 3 chunks (trailing bytes after %%EOF are tolerated by PDF readers)
        $pdf = $this->pdfUpload()->getContent();
        $content = $pdf.str_repeat("% padding\n", (int) ceil((2 * ChunkedUploadService::CHUNK_SIZE + 1000) / 10));
        $size = strlen($content);
        $init = $this->signIn($u)->postJson('/api/v1/uploads', ['name' => 'big-report.pdf', 'size' => $size])->assertCreated();
        $id = $init->json('upload_id');
        $cs = $init->json('chunk_size');
        $this->assertSame(3, $init->json('total_chunks'));
        $chunks = str_split($content, $cs);

        $this->putChunk($id, 2, $chunks[2])->assertOk();
        $this->putChunk($id, 0, $chunks[0])->assertOk();
        $this->postJson("/api/v1/uploads/$id/complete")->assertStatus(409)->assertJsonPath('code', 'upload_incomplete')->assertJsonPath('missing_chunks', [1]);
        $this->getJson("/api/v1/uploads/$id")->assertJsonPath('received_chunks', [0, 2]);   // resume point
        $this->putChunk($id, 1, substr($chunks[1], 0, 10))->assertStatus(422);                    // wrong size rejected
        $this->putChunk($id, 1, $chunks[1])->assertOk()->assertJsonPath('complete', true);
        $this->putChunk($id, 1, $chunks[1])->assertOk();                                          // idempotent retry

        $r = $this->postJson("/api/v1/uploads/$id/complete")->assertCreated()->assertJsonPath('data.format', 'pdf');
        $f = StoredFile::where('uuid', $r->json('data.uuid'))->first();
        $this->assertSame(hash('sha256', $content), $f->sha256);
        $this->assertSame($size, (int) $f->size);
        $this->assertDirectoryDoesNotExist(config('metastudio.processing.storage_root').'/chunks/'.$id);
        $this->getJson("/api/v1/uploads/$id")->assertNotFound();
    }

    public function test_limits_ownership_and_security_pipeline(): void
    {
        $free = $this->makeUser();
        $this->signIn($free)->postJson('/api/v1/uploads', ['name' => 'x.pdf', 'size' => 30 * 1024 * 1024])->assertStatus(413);
        $id = $this->postJson('/api/v1/uploads', ['name' => 'evil.pdf', 'size' => 20])->assertCreated()->json('upload_id');
        $other = $this->makeUser();
        $this->signIn($other);
        $this->putChunk($id, 0, str_repeat('A', 20))->assertNotFound();
        $this->signIn($free);
        $this->putChunk($id, 0, "MZ\x90\x00".str_repeat('A', 16))->assertOk();
        $this->postJson("/api/v1/uploads/$id/complete")->assertStatus(415);              // same executable check as normal uploads
        $this->putChunk('not-a-uuid', 0, 'x')->assertNotFound();
    }
}
