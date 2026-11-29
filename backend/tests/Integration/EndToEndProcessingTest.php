<?php

namespace Tests\Integration;

use App\Models\StoredFile;
use Illuminate\Foundation\Testing\RefreshDatabase;
use Illuminate\Http\UploadedFile;
use Illuminate\Support\Facades\Http;
use Tests\TestCase;

/**
 * Full stack: HTTP API → job → (sync) queue worker → REAL processing service → registered outputs → signed download.
 * Requires the processing service running with the same storage root and token (see TESTING_STRATEGY.md):
 *   MS_STORAGE_ROOT=/tmp/metastudio-test-storage MS_INTERNAL_TOKEN=test-token uvicorn app.main:app --port 8199
 */
class EndToEndProcessingTest extends TestCase
{
    use RefreshDatabase;

    protected function setUp(): void
    {
        parent::setUp();
        try {
            $ok = Http::timeout(2)->get(config('metastudio.processing.url').'/health')->json('status') === 'ok';
        } catch (\Throwable) {
            $ok = false;
        }
        if (! $ok) {
            $this->markTestSkipped('Processing service not running on '.config('metastudio.processing.url'));
        }
        $this->seedPlans();
    }

    private function fixture(string $name): UploadedFile
    {
        $path = sys_get_temp_dir().'/e2e-'.$name;
        $script = match ($name) {
            'report.pdf' => "import pymupdf;d=pymupdf.open()\nfor i in range(3):\n p=d.new_page();p.insert_text((72,72),f'Quarterly report page {i+1}  contact jane@example.com',fontsize=14)\nd.set_metadata({'author':'Jane Analyst','title':'Q3'});d.save('$path')",
            'photo.jpg' => "from PIL import Image;Image.new('RGB',(320,240),(20,90,200)).save('$path')",
        };
        exec('python3 -c '.escapeshellarg($script), $o, $rc);
        $this->assertSame(0, $rc, 'fixture generation failed');
        if ($name === 'photo.jpg') {
            exec('exiftool -overwrite_original -Make=Nikon -Artist=Sam -GPSLatitude=9.0765 -GPSLatitudeRef=N -GPSLongitude=7.3986 -GPSLongitudeRef=E '.escapeshellarg($path));
        }

        return new UploadedFile($path, $name, null, null, true);
    }

    private function run_(string $tool, array $files, array $params = []): array
    {
        $r = $this->postJson('/api/v1/jobs', ['tool' => $tool, 'files' => $files, 'params' => $params])->assertStatus(202);

        return $this->getJson('/api/v1/jobs/'.$r->json('data.uuid'))->assertOk()->json('data');
    }

    public function test_real_pipeline_metadata_pdf_and_download(): void
    {
        $u = $this->makeUser('professional', 1000);
        $this->signIn($u);
        $photo = $this->post('/api/v1/files', ['file' => $this->fixture('photo.jpg')], ['Accept' => 'application/json'])->assertCreated()->json('data.uuid');
        $pdf = $this->post('/api/v1/files', ['file' => $this->fixture('report.pdf')], ['Accept' => 'application/json'])->assertCreated()->json('data.uuid');

        // metadata extraction persisted to the structured metadata model
        $job = $this->run_('metadata-viewer', [$photo]);
        $this->assertSame('completed', $job['status'], json_encode($job['error']));
        $this->assertEqualsWithDelta(9.0765, $job['result']['gps']['latitude'], 0.001);
        $this->getJson("/api/v1/files/$photo")->assertJsonPath('data.metadata.summary.author', 'Sam');

        // sanitisation: verified GPS removal in a NEW file; original untouched
        $job = $this->run_('metadata-remover', [$photo], ['mode' => 'all', 'keep' => ['copyright']]);
        $this->assertSame('completed', $job['status'], json_encode($job['error']));
        $this->assertTrue($job['result']['verification']['gps_removed']);
        $clean = StoredFile::where('uuid', $job['outputs'][0]['uuid'])->first();
        exec('exiftool -s -GPSLatitude -Artist '.escapeshellarg($clean->absolutePath()), $out);
        $this->assertSame([], $out, 'sanitised output still contains GPS/author');
        $orig = StoredFile::where('uuid', $photo)->first();
        $this->assertSame($orig->sha256, hash_file('sha256', $orig->absolutePath()), 'original must never be modified');

        // PDF: redact then verify through a second real job
        $job = $this->run_('redact-pdf', [$pdf], ['patterns' => ['email']]);
        $this->assertSame('completed', $job['status'], json_encode($job['error']));
        $redacted = $job['outputs'][0]['uuid'];
        $job = $this->run_('pdf-to-text', [$redacted]);
        $txt = file_get_contents(StoredFile::where('uuid', $job['outputs'][0]['uuid'])->first()->absolutePath());
        $this->assertStringContainsString('Quarterly report page 3', $txt);
        $this->assertStringNotContainsString('jane@example.com', $txt);

        // password-protected PDF: secret reaches the worker, never the database
        $job = $this->run_('protect-pdf', [$pdf], ['user_password' => 'Sup3r-secret!']);
        $this->assertSame('completed', $job['status']);
        $this->assertDatabaseMissing('processing_jobs', ['params' => json_encode(['user_password' => 'Sup3r-secret!'])]);
        $this->assertStringNotContainsString('Sup3r-secret!', json_encode(\App\Models\ProcessingJob::all()->toArray()));
        $locked = $job['outputs'][0]['uuid'];
        $job = $this->run_('rotate-pdf', [$locked], ['angle' => 90]);
        $this->assertSame('failed', $job['status']);
        $this->assertSame('password_required', $job['error']['code']);

        // merge (multi-input order) + signed download of the real file
        $job = $this->run_('merge-pdf', [$pdf, $redacted]);
        $this->assertSame(6, $job['result']['pages']);
        $url = $this->postJson('/api/v1/files/'.$job['outputs'][0]['uuid'].'/download-link')->json('url');
        $resp = $this->get($url)->assertOk();
        $this->assertStringStartsWith('%PDF', $resp->streamedContent());

        // credits charged per tool cost, usage recorded
        $this->assertGreaterThan(0, \App\Models\UsageRecord::where('user_id', $u->id)->count());
        $this->assertLessThan(1000, app(\App\Services\CreditService::class)->balance($u));
    }
}
