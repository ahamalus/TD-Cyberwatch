<?php

use Illuminate\Database\Migrations\Migration;
use Illuminate\Database\Schema\Blueprint;
use Illuminate\Support\Facades\Schema;

return new class extends Migration
{
    public function up(): void
    {
        Schema::create('processing_tools', function (Blueprint $t) {
            $t->id();
            $t->string('slug', 80)->unique();          // matches config/tools.php
            $t->boolean('enabled')->default(true);
            $t->string('min_plan', 32)->nullable();    // override of registry tier
            $t->unsignedInteger('credit_cost')->nullable();
            $t->json('settings')->nullable();
            $t->timestamps();
        });

        Schema::create('processing_batches', function (Blueprint $t) {
            $t->id();
            $t->uuid('uuid')->unique();
            $t->foreignId('user_id')->constrained()->cascadeOnDelete();
            $t->foreignId('organisation_id')->nullable()->constrained()->nullOnDelete();
            $t->string('tool_slug', 80);
            $t->json('params')->nullable();
            $t->unsignedInteger('total_jobs')->default(0);
            $t->unsignedInteger('completed_jobs')->default(0);
            $t->unsignedInteger('failed_jobs')->default(0);
            $t->string('status', 20)->default('queued')->index();
            $t->timestamp('finished_at')->nullable();
            $t->timestamps();
            $t->index(['user_id', 'created_at']);
        });

        Schema::create('processing_jobs', function (Blueprint $t) {
            $t->id();
            $t->uuid('uuid')->unique();
            $t->foreignId('user_id')->nullable()->constrained()->nullOnDelete();
            $t->foreignId('organisation_id')->nullable()->constrained()->nullOnDelete();
            $t->foreignId('workspace_id')->nullable()->constrained()->nullOnDelete();
            $t->foreignId('batch_id')->nullable()->constrained('processing_batches')->cascadeOnDelete();
            $t->foreignId('api_key_id')->nullable()->index();
            $t->string('tool_slug', 80)->index();
            $t->string('operation', 80);
            // pending | validating | queued | processing | verifying | completed | failed | cancelled | expired
            $t->string('status', 20)->default('pending')->index();
            $t->unsignedTinyInteger('progress')->default(0);
            $t->string('queue', 20)->default('default');
            $t->unsignedTinyInteger('priority')->default(5);
            $t->json('params')->nullable();       // secrets (passwords) are never persisted
            $t->json('result_data')->nullable();
            $t->json('warnings')->nullable();
            $t->string('error_code', 64)->nullable();
            $t->text('error_message')->nullable();
            $t->unsignedTinyInteger('attempts')->default(0);
            $t->unsignedInteger('duration_ms')->nullable();
            $t->unsignedInteger('credits_charged')->default(0);
            $t->string('source', 16)->default('web'); // web | api | batch | signature
            $t->timestamp('queued_at')->nullable();
            $t->timestamp('started_at')->nullable();
            $t->timestamp('finished_at')->nullable();
            $t->timestamp('expires_at')->nullable()->index();
            $t->timestamps();
            $t->index(['user_id', 'created_at']);
            $t->index(['organisation_id', 'created_at']);
            $t->index(['status', 'created_at']);
        });

        Schema::create('processing_job_steps', function (Blueprint $t) {
            $t->id();
            $t->foreignId('processing_job_id')->constrained()->cascadeOnDelete();
            $t->string('name', 40);   // validating | queued | processing | verifying | storing
            $t->string('status', 20);
            $t->text('message')->nullable();
            $t->timestamp('started_at')->nullable();
            $t->timestamp('finished_at')->nullable();
            $t->timestamps();
        });

        Schema::create('files', function (Blueprint $t) {
            $t->id();
            $t->uuid('uuid')->unique();
            $t->foreignId('user_id')->nullable()->constrained()->nullOnDelete();
            $t->foreignId('organisation_id')->nullable()->constrained()->nullOnDelete();
            $t->foreignId('workspace_id')->nullable()->constrained()->nullOnDelete();
            $t->foreignId('parent_file_id')->nullable()->constrained('files')->nullOnDelete();
            $t->foreignId('processing_job_id')->nullable()->constrained()->nullOnDelete();
            $t->string('kind', 16)->default('upload'); // upload | result | thumbnail | preview
            $t->string('original_name');
            $t->string('storage_disk', 32)->default('private');
            $t->string('storage_path');
            $t->unsignedBigInteger('size');
            $t->string('mime', 128);
            $t->string('detected_format', 32)->index();
            $t->string('family', 16)->index();
            $t->string('extension', 16)->nullable();
            $t->boolean('extension_mismatch')->default(false);
            $t->char('sha256', 64)->index();
            $t->string('scan_status', 16)->default('not_scanned'); // clean | infected | not_scanned | error
            $t->unsignedInteger('download_count')->default(0);
            $t->timestamp('expires_at')->nullable()->index();
            $t->timestamps();
            $t->softDeletes();
            $t->index(['user_id', 'kind', 'created_at']);
        });

        Schema::create('processing_job_inputs', function (Blueprint $t) {
            $t->foreignId('processing_job_id')->constrained()->cascadeOnDelete();
            $t->foreignId('file_id')->constrained()->cascadeOnDelete();
            $t->unsignedSmallInteger('position')->default(0);
            $t->primary(['processing_job_id', 'file_id']);
        });

        Schema::create('processing_results', function (Blueprint $t) {
            $t->id();
            $t->foreignId('processing_job_id')->constrained()->cascadeOnDelete();
            $t->foreignId('file_id')->constrained()->cascadeOnDelete();
            $t->string('role', 20)->default('result'); // result | thumbnail | preview | report
            $t->timestamps();
        });

        Schema::create('file_versions', function (Blueprint $t) {
            $t->id();
            $t->foreignId('file_id')->constrained()->cascadeOnDelete();           // the root (original) upload
            $t->foreignId('version_file_id')->constrained('files')->cascadeOnDelete();
            $t->unsignedInteger('version');
            $t->foreignId('processing_job_id')->nullable()->constrained()->nullOnDelete();
            $t->string('change_summary')->nullable();
            $t->timestamps();
            $t->unique(['file_id', 'version']);
        });

        Schema::create('file_hashes', function (Blueprint $t) {
            $t->id();
            $t->foreignId('file_id')->constrained()->cascadeOnDelete();
            $t->string('algorithm', 16);
            $t->string('value', 128)->index();
            $t->timestamps();
            $t->unique(['file_id', 'algorithm']);
        });

        Schema::create('file_metadata', function (Blueprint $t) {
            $t->id();
            $t->foreignId('file_id')->unique()->constrained()->cascadeOnDelete();
            // searchable core fields
            $t->string('title')->nullable();
            $t->string('author')->nullable()->index();
            $t->string('software')->nullable();
            $t->string('camera')->nullable();
            $t->string('created_at_raw')->nullable();
            $t->decimal('gps_latitude', 10, 7)->nullable();
            $t->decimal('gps_longitude', 10, 7)->nullable();
            $t->unsignedInteger('field_count')->default(0);
            // extensible structured model
            $t->json('summary')->nullable();
            $t->json('groups')->nullable();
            $t->json('editable')->nullable();
            $t->timestamp('extracted_at')->nullable();
            $t->timestamps();
        });

        Schema::create('metadata_fields', function (Blueprint $t) {
            $t->id();
            $t->foreignId('file_metadata_id')->constrained('file_metadata')->cascadeOnDelete();
            $t->string('group', 64);
            $t->string('name', 128);
            $t->text('value')->nullable();
            $t->index(['group', 'name']);
        });

        Schema::create('metadata_profiles', function (Blueprint $t) {
            $t->id();
            $t->uuid('uuid')->unique();
            $t->foreignId('user_id')->constrained()->cascadeOnDelete();
            $t->foreignId('organisation_id')->nullable()->constrained()->cascadeOnDelete();
            $t->string('name');
            $t->string('type', 16)->default('edit'); // edit | sanitise
            $t->json('set_fields')->nullable();
            $t->json('remove_fields')->nullable();
            $t->json('keep_fields')->nullable();
            $t->string('removal_mode', 16)->nullable();
            $t->timestamps();
        });

        Schema::create('file_comparisons', function (Blueprint $t) {
            $t->id();
            $t->foreignId('user_id')->constrained()->cascadeOnDelete();
            $t->foreignId('file_a_id')->constrained('files')->cascadeOnDelete();
            $t->foreignId('file_b_id')->constrained('files')->cascadeOnDelete();
            $t->foreignId('processing_job_id')->nullable()->constrained()->nullOnDelete();
            $t->string('type', 32);
            $t->json('summary')->nullable();
            $t->timestamps();
        });

        Schema::create('reports', function (Blueprint $t) {
            $t->id();
            $t->uuid('uuid')->unique();
            $t->foreignId('user_id')->constrained()->cascadeOnDelete();
            $t->foreignId('processing_job_id')->nullable()->constrained()->nullOnDelete();
            $t->foreignId('file_id')->nullable()->constrained()->nullOnDelete();
            $t->string('type', 32);  // metadata | forensic | ai | comparison
            $t->string('title');
            $t->timestamps();
        });
    }

    public function down(): void
    {
        foreach (['reports', 'file_comparisons', 'metadata_profiles', 'metadata_fields', 'file_metadata', 'file_hashes',
                  'file_versions', 'processing_results', 'processing_job_inputs', 'files', 'processing_job_steps',
                  'processing_jobs', 'processing_batches', 'processing_tools'] as $table) {
            Schema::dropIfExists($table);
        }
    }
};
