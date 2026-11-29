<?php

use Illuminate\Database\Migrations\Migration;
use Illuminate\Database\Schema\Blueprint;
use Illuminate\Support\Facades\Schema;

return new class extends Migration
{
    public function up(): void
    {
        Schema::create('roles', function (Blueprint $t) {
            $t->id();
            $t->string('slug', 40)->unique();
            $t->string('name');
            $t->string('scope', 16)->default('system'); // system | organisation
            $t->string('description')->nullable();
            $t->timestamps();
        });

        Schema::create('permissions', function (Blueprint $t) {
            $t->id();
            $t->string('slug', 80)->unique();
            $t->string('description')->nullable();
            $t->timestamps();
        });

        Schema::create('permission_role', function (Blueprint $t) {
            $t->foreignId('role_id')->constrained()->cascadeOnDelete();
            $t->foreignId('permission_id')->constrained()->cascadeOnDelete();
            $t->primary(['role_id', 'permission_id']);
        });

        Schema::create('organisations', function (Blueprint $t) {
            $t->id();
            $t->uuid('uuid')->unique();
            $t->string('name');
            $t->string('slug')->unique();
            $t->foreignId('owner_id')->constrained('users');
            $t->string('billing_email')->nullable();
            $t->string('country', 2)->nullable();
            $t->json('settings')->nullable();
            $t->timestamps();
            $t->softDeletes();
        });

        Schema::create('organisation_members', function (Blueprint $t) {
            $t->id();
            $t->foreignId('organisation_id')->constrained()->cascadeOnDelete();
            $t->foreignId('user_id')->constrained()->cascadeOnDelete();
            $t->string('role', 32)->default('member'); // owner | admin | member | viewer
            $t->timestamp('joined_at')->nullable();
            $t->timestamps();
            $t->unique(['organisation_id', 'user_id']);
        });

        Schema::create('organisation_invitations', function (Blueprint $t) {
            $t->id();
            $t->foreignId('organisation_id')->constrained()->cascadeOnDelete();
            $t->string('email');
            $t->string('role', 32)->default('member');
            $t->string('token_hash', 64)->unique();
            $t->foreignId('invited_by')->constrained('users');
            $t->timestamp('expires_at');
            $t->timestamp('accepted_at')->nullable();
            $t->timestamps();
            $t->index(['organisation_id', 'email']);
        });

        Schema::create('workspaces', function (Blueprint $t) {
            $t->id();
            $t->uuid('uuid')->unique();
            $t->foreignId('organisation_id')->nullable()->constrained()->cascadeOnDelete();
            $t->foreignId('owner_id')->constrained('users')->cascadeOnDelete();
            $t->string('name');
            $t->string('type', 16)->default('personal'); // personal | team
            $t->text('description')->nullable();
            $t->timestamps();
            $t->softDeletes();
        });

        Schema::create('workspace_members', function (Blueprint $t) {
            $t->id();
            $t->foreignId('workspace_id')->constrained()->cascadeOnDelete();
            $t->foreignId('user_id')->constrained()->cascadeOnDelete();
            $t->string('role', 32)->default('editor'); // manager | editor | viewer
            $t->timestamps();
            $t->unique(['workspace_id', 'user_id']);
        });
    }

    public function down(): void
    {
        foreach (['workspace_members', 'workspaces', 'organisation_invitations', 'organisation_members', 'organisations',
                  'permission_role', 'permissions', 'roles'] as $table) {
            Schema::dropIfExists($table);
        }
    }
};
