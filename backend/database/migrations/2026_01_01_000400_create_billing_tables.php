<?php

use Illuminate\Database\Migrations\Migration;
use Illuminate\Database\Schema\Blueprint;
use Illuminate\Support\Facades\Schema;

return new class extends Migration
{
    public function up(): void
    {
        Schema::create('plans', function (Blueprint $t) {
            $t->id();
            $t->string('slug', 32)->unique(); // free | starter | professional | business | enterprise
            $t->string('name');
            $t->text('description')->nullable();
            $t->unsignedSmallInteger('tier')->default(0); // ordering / comparison
            $t->unsignedInteger('price_monthly_minor')->default(0); // minor units (kobo/cents)
            $t->unsignedInteger('price_yearly_minor')->default(0);
            $t->char('currency', 3)->default('USD');
            $t->json('prices')->nullable(); // {"NGN": {"monthly": ..., "yearly": ...}}
            $t->json('limits');             // max_file_mb, daily_jobs, monthly_credits, batch_size, api_requests_per_minute, retention_hours, seats
            $t->json('features');
            $t->boolean('is_public')->default(true);
            $t->boolean('is_active')->default(true);
            $t->json('gateway_plan_codes')->nullable(); // {"paystack": "PLN_x", "stripe": "price_x"}
            $t->timestamps();
        });

        Schema::create('subscriptions', function (Blueprint $t) {
            $t->id();
            $t->uuid('uuid')->unique();
            $t->foreignId('user_id')->constrained()->cascadeOnDelete();
            $t->foreignId('organisation_id')->nullable()->constrained()->cascadeOnDelete();
            $t->foreignId('plan_id')->constrained();
            $t->string('status', 20)->index(); // trialing | active | past_due | cancelled | expired | incomplete
            $t->string('interval', 10)->default('monthly');
            $t->char('currency', 3)->default('USD');
            $t->string('gateway', 20)->nullable();
            $t->string('gateway_subscription_id')->nullable()->index();
            $t->string('gateway_customer_id')->nullable();
            $t->timestamp('trial_ends_at')->nullable();
            $t->timestamp('current_period_start')->nullable();
            $t->timestamp('current_period_end')->nullable();
            $t->boolean('cancel_at_period_end')->default(false);
            $t->timestamp('cancelled_at')->nullable();
            $t->unsignedSmallInteger('failed_payment_count')->default(0);
            $t->timestamps();
        });

        Schema::create('payments', function (Blueprint $t) {
            $t->id();
            $t->uuid('uuid')->unique();
            $t->foreignId('user_id')->constrained()->cascadeOnDelete();
            $t->foreignId('subscription_id')->nullable()->constrained()->nullOnDelete();
            $t->string('gateway', 20);
            $t->string('reference')->unique();
            $t->unsignedBigInteger('amount_minor');
            $t->char('currency', 3);
            $t->string('status', 20)->index(); // pending | succeeded | failed | refunded
            $t->string('purpose', 20)->default('subscription'); // subscription | credits
            $t->json('gateway_payload')->nullable();
            $t->string('failure_reason')->nullable();
            $t->timestamp('paid_at')->nullable();
            $t->timestamps();
        });

        Schema::create('invoices', function (Blueprint $t) {
            $t->id();
            $t->uuid('uuid')->unique();
            $t->string('number')->unique();
            $t->foreignId('user_id')->constrained()->cascadeOnDelete();
            $t->foreignId('organisation_id')->nullable()->constrained()->nullOnDelete();
            $t->foreignId('subscription_id')->nullable()->constrained()->nullOnDelete();
            $t->foreignId('payment_id')->nullable()->constrained()->nullOnDelete();
            $t->unsignedBigInteger('subtotal_minor');
            $t->unsignedBigInteger('tax_minor')->default(0);
            $t->unsignedBigInteger('total_minor');
            $t->char('currency', 3);
            $t->string('status', 16); // draft | open | paid | void
            $t->json('lines');
            $t->json('billing_details')->nullable();
            $t->timestamp('issued_at');
            $t->timestamp('due_at')->nullable();
            $t->timestamp('paid_at')->nullable();
            $t->timestamps();
        });

        Schema::create('processing_credits', function (Blueprint $t) { // immutable ledger
            $t->id();
            $t->foreignId('user_id')->constrained()->cascadeOnDelete();
            $t->foreignId('organisation_id')->nullable()->constrained()->nullOnDelete();
            $t->integer('delta');
            $t->integer('balance_after');
            $t->string('reason', 40); // monthly_grant | purchase | job | refund | admin_adjustment
            $t->foreignId('processing_job_id')->nullable()->constrained()->nullOnDelete();
            $t->foreignId('payment_id')->nullable()->constrained()->nullOnDelete();
            $t->string('note')->nullable();
            $t->timestamps();
            $t->index(['user_id', 'created_at']);
        });

        Schema::create('usage_records', function (Blueprint $t) {
            $t->id();
            $t->foreignId('user_id')->nullable()->constrained()->nullOnDelete();
            $t->foreignId('organisation_id')->nullable()->constrained()->nullOnDelete();
            $t->foreignId('processing_job_id')->nullable()->constrained()->nullOnDelete();
            $t->foreignId('api_key_id')->nullable();
            $t->string('tool_slug', 80)->index();
            $t->string('category', 32)->index();
            $t->string('file_format', 32)->nullable()->index();
            $t->unsignedBigInteger('bytes_in')->default(0);
            $t->unsignedBigInteger('bytes_out')->default(0);
            $t->unsignedInteger('credits')->default(0);
            $t->boolean('succeeded')->default(true);
            $t->unsignedInteger('duration_ms')->nullable();
            $t->date('usage_date')->index();
            $t->timestamps();
            $t->index(['user_id', 'usage_date']);
        });
    }

    public function down(): void
    {
        foreach (['usage_records', 'processing_credits', 'invoices', 'payments', 'subscriptions', 'plans'] as $table) {
            Schema::dropIfExists($table);
        }
    }
};
