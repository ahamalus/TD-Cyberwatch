<?php

use Illuminate\Database\Migrations\Migration;
use Illuminate\Database\Schema\Blueprint;
use Illuminate\Support\Facades\Schema;

return new class extends Migration
{
    public function up(): void
    {
        Schema::table('subscriptions', function (Blueprint $t) {
            // Downgrades take effect at the end of the paid period
            $t->foreignId('scheduled_plan_id')->nullable()->after('plan_id')->constrained('plans')->nullOnDelete();
            $t->string('scheduled_interval', 10)->nullable()->after('scheduled_plan_id');
        });
    }

    public function down(): void
    {
        Schema::table('subscriptions', function (Blueprint $t) {
            $t->dropConstrainedForeignId('scheduled_plan_id');
            $t->dropColumn('scheduled_interval');
        });
    }
};
