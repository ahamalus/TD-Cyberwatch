<?php

use Illuminate\Database\Migrations\Migration;
use Illuminate\Database\Schema\Blueprint;
use Illuminate\Support\Facades\Schema;

return new class extends Migration
{
    public function up(): void
    {
        Schema::create('api_keys', function (Blueprint $t) {
            $t->id();
            $t->uuid('uuid')->unique();
            $t->foreignId('user_id')->constrained()->cascadeOnDelete();
            $t->foreignId('organisation_id')->nullable()->constrained()->cascadeOnDelete();
            $t->string('name');
            $t->string('prefix', 16)->index();       // shown to users: tdms_live_xxxx
            $t->char('key_hash', 64)->unique();      // SHA-256 of the secret; the secret is shown once
            $t->json('abilities')->nullable();
            $t->boolean('sandbox')->default(false);
            $t->timestamp('last_used_at')->nullable();
            $t->timestamp('expires_at')->nullable();
            $t->timestamp('revoked_at')->nullable();
            $t->timestamps();
        });

        Schema::create('api_requests', function (Blueprint $t) {
            $t->id();
            $t->foreignId('api_key_id')->nullable()->constrained()->nullOnDelete();
            $t->foreignId('user_id')->nullable()->constrained()->nullOnDelete();
            $t->string('method', 8);
            $t->string('path', 255);
            $t->unsignedSmallInteger('status');
            $t->unsignedInteger('duration_ms');
            $t->string('ip', 45)->nullable();
            $t->timestamp('created_at')->index();
        });

        Schema::create('webhooks', function (Blueprint $t) {
            $t->id();
            $t->uuid('uuid')->unique();
            $t->foreignId('user_id')->constrained()->cascadeOnDelete();
            $t->foreignId('organisation_id')->nullable()->constrained()->cascadeOnDelete();
            $t->string('url', 500);
            $t->text('secret'); // encrypted
            $t->json('events');
            $t->boolean('active')->default(true);
            $t->unsignedSmallInteger('consecutive_failures')->default(0);
            $t->unsignedSmallInteger('last_status')->nullable();
            $t->timestamp('last_delivered_at')->nullable();
            $t->timestamps();
        });

        Schema::create('webhook_deliveries', function (Blueprint $t) {
            $t->id();
            $t->foreignId('webhook_id')->constrained()->cascadeOnDelete();
            $t->string('event', 60);
            $t->json('payload');
            $t->unsignedSmallInteger('status')->nullable();
            $t->unsignedTinyInteger('attempts')->default(0);
            $t->text('response_excerpt')->nullable();
            $t->timestamp('delivered_at')->nullable();
            $t->timestamps();
        });

        Schema::create('ai_providers', function (Blueprint $t) {
            $t->id();
            $t->string('name');
            $t->string('driver', 32); // anthropic | openai_compatible
            $t->string('model');
            $t->text('api_key')->nullable(); // encrypted, never returned by the API
            $t->string('base_url')->nullable();
            $t->string('effort', 10)->default('high');
            $t->boolean('is_default')->default(false);
            $t->boolean('active')->default(true);
            $t->boolean('zero_retention')->default(false); // contractual no-retention / no-training confirmed
            $t->timestamps();
        });

        Schema::create('ai_usage', function (Blueprint $t) {
            $t->id();
            $t->foreignId('user_id')->nullable()->constrained()->nullOnDelete();
            $t->foreignId('processing_job_id')->nullable()->constrained()->nullOnDelete();
            $t->foreignId('ai_provider_id')->nullable()->constrained()->nullOnDelete();
            $t->string('model');
            $t->unsignedInteger('input_tokens')->default(0);
            $t->unsignedInteger('output_tokens')->default(0);
            $t->timestamps();
        });

        Schema::create('audit_logs', function (Blueprint $t) {
            $t->id();
            $t->foreignId('user_id')->nullable()->constrained()->nullOnDelete();
            $t->foreignId('organisation_id')->nullable()->constrained()->nullOnDelete();
            $t->string('action', 80)->index();
            $t->string('subject_type', 80)->nullable();
            $t->string('subject_id', 64)->nullable();
            $t->string('ip', 45)->nullable();
            $t->string('user_agent', 255)->nullable();
            $t->json('context')->nullable();
            $t->timestamp('created_at')->index();
            $t->index(['subject_type', 'subject_id']);
        });

        Schema::create('notifications', function (Blueprint $t) {
            $t->uuid('id')->primary();
            $t->string('type');
            $t->morphs('notifiable');
            $t->text('data');
            $t->timestamp('read_at')->nullable();
            $t->timestamps();
        });

        Schema::create('support_tickets', function (Blueprint $t) {
            $t->id();
            $t->uuid('uuid')->unique();
            $t->foreignId('user_id')->constrained()->cascadeOnDelete();
            $t->foreignId('assigned_to')->nullable()->constrained('users')->nullOnDelete();
            $t->string('subject');
            $t->string('category', 32)->default('general');
            $t->string('priority', 16)->default('normal');
            $t->string('status', 16)->default('open')->index(); // open | pending | resolved | closed
            $t->timestamps();
        });

        Schema::create('support_ticket_messages', function (Blueprint $t) {
            $t->id();
            $t->foreignId('support_ticket_id')->constrained()->cascadeOnDelete();
            $t->foreignId('user_id')->nullable()->constrained()->nullOnDelete();
            $t->text('body');
            $t->boolean('is_staff')->default(false);
            $t->timestamps();
        });

        Schema::create('system_settings', function (Blueprint $t) {
            $t->id();
            $t->string('key', 100)->unique();
            $t->json('value')->nullable();
            $t->timestamps();
        });

        Schema::create('announcements', function (Blueprint $t) {
            $t->id();
            $t->string('title');
            $t->text('body');
            $t->string('level', 16)->default('info');
            $t->boolean('active')->default(true);
            $t->timestamp('starts_at')->nullable();
            $t->timestamp('ends_at')->nullable();
            $t->timestamps();
        });
    }

    public function down(): void
    {
        foreach (['announcements', 'system_settings', 'support_ticket_messages', 'support_tickets', 'notifications',
                  'audit_logs', 'ai_usage', 'ai_providers', 'webhook_deliveries', 'webhooks', 'api_requests', 'api_keys'] as $table) {
            Schema::dropIfExists($table);
        }
    }
};
