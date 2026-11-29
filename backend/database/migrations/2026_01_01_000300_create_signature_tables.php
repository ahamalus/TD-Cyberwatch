<?php

use Illuminate\Database\Migrations\Migration;
use Illuminate\Database\Schema\Blueprint;
use Illuminate\Support\Facades\Schema;

return new class extends Migration
{
    public function up(): void
    {
        Schema::create('signature_requests', function (Blueprint $t) {
            $t->id();
            $t->uuid('uuid')->unique();
            $t->foreignId('owner_id')->constrained('users')->cascadeOnDelete();
            $t->foreignId('organisation_id')->nullable()->constrained()->nullOnDelete();
            $t->foreignId('file_id')->constrained()->cascadeOnDelete();          // original document
            $t->foreignId('current_file_id')->nullable()->constrained('files')->nullOnDelete(); // latest signed version
            $t->string('title');
            $t->text('message')->nullable();
            $t->boolean('sequential')->default(true);
            $t->string('status', 20)->default('pending')->index(); // draft | pending | completed | declined | cancelled | expired
            $t->timestamp('expires_at')->nullable();
            $t->timestamp('completed_at')->nullable();
            $t->timestamps();
        });

        Schema::create('signature_request_signers', function (Blueprint $t) {
            $t->id();
            $t->foreignId('signature_request_id')->constrained()->cascadeOnDelete();
            $t->string('name');
            $t->string('email');
            $t->unsignedSmallInteger('order')->default(1);
            $t->string('status', 20)->default('pending'); // pending | viewed | signed | declined
            $t->string('token_hash', 64)->unique();
            $t->json('placement')->nullable();
            $t->timestamp('viewed_at')->nullable();
            $t->timestamp('signed_at')->nullable();
            $t->string('ip', 45)->nullable();
            $t->string('user_agent', 255)->nullable();
            $t->text('decline_reason')->nullable();
            $t->timestamps();
        });

        Schema::create('signatures', function (Blueprint $t) {
            $t->id();
            $t->foreignId('user_id')->nullable()->constrained()->nullOnDelete();
            $t->foreignId('signature_request_signer_id')->nullable()->constrained()->nullOnDelete();
            $t->foreignId('file_id')->nullable()->constrained()->nullOnDelete();         // signed output
            $t->foreignId('processing_job_id')->nullable()->constrained()->nullOnDelete();
            $t->string('type', 16); // electronic | digital
            $t->string('method', 16)->nullable(); // drawn | typed | uploaded | certificate
            $t->string('signer_name');
            $t->string('signer_email')->nullable();
            $t->string('certificate_subject')->nullable();
            $t->string('certificate_issuer')->nullable();
            $t->char('document_sha256_before', 64)->nullable();
            $t->char('document_sha256_after', 64)->nullable();
            $t->string('ip', 45)->nullable();
            $t->timestamp('signed_at');
            $t->timestamps();
        });
    }

    public function down(): void
    {
        Schema::dropIfExists('signatures');
        Schema::dropIfExists('signature_request_signers');
        Schema::dropIfExists('signature_requests');
    }
};
