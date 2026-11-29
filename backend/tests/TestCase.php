<?php

namespace Tests;

use App\Models\Plan;
use App\Models\User;
use App\Services\Billing\BillingService;
use App\Services\CreditService;
use Database\Seeders\DatabaseSeeder;
use Illuminate\Foundation\Testing\TestCase as BaseTestCase;
use Illuminate\Http\UploadedFile;
use Illuminate\Support\Facades\File;

abstract class TestCase extends BaseTestCase
{
    protected function setUp(): void
    {
        parent::setUp();
        File::ensureDirectoryExists(config('metastudio.processing.storage_root'));
        // Behave like the SPA: requests from the stateful frontend origin get a session (Sanctum statefulApi)
        $this->withHeader('Origin', 'http://localhost');
    }

    /** Switch identity like a fresh sign-in (new session), as a real browser would. */
    protected function signIn(\App\Models\User $user): static
    {
        $this->flushSession();
        $this->app['auth']->forgetGuards();

        return $this->actingAs($user);
    }

    protected function seedPlans(): void
    {
        $this->seed(DatabaseSeeder::class);
    }

    protected function makeUser(string $plan = 'free', int $credits = 500, array $attrs = []): User
    {
        $u = User::factory()->create($attrs);
        if ($plan !== 'free') {
            app(BillingService::class)->activate($u, Plan::where('slug', $plan)->firstOrFail(), 'monthly', null, null, null);
        }
        $balance = app(CreditService::class)->balance($u);
        if ($credits - $balance !== 0) {
            app(CreditService::class)->apply($u, $credits - $balance, 'admin_adjustment');
        }

        return $u->fresh();
    }

    /** A real minimal PDF (valid structure) for upload tests. */
    protected function pdfUpload(string $name = 'doc.pdf'): UploadedFile
    {
        $pdf = "%PDF-1.4\n1 0 obj<</Type/Catalog/Pages 2 0 R>>endobj\n2 0 obj<</Type/Pages/Kids[3 0 R]/Count 1>>endobj\n"
            ."3 0 obj<</Type/Page/Parent 2 0 R/MediaBox[0 0 200 200]>>endobj\ntrailer<</Root 1 0 R>>\n%%EOF\n";

        return UploadedFile::fake()->createWithContent($name, $pdf);
    }

    protected function pngUpload(string $name = 'img.png'): UploadedFile
    {
        $im = imagecreatetruecolor(20, 20);
        ob_start();
        imagepng($im);

        return UploadedFile::fake()->createWithContent($name, ob_get_clean());
    }
}
