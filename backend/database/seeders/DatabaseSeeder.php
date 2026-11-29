<?php

namespace Database\Seeders;

use App\Models\Permission;
use App\Models\Plan;
use App\Models\Role;
use App\Models\User;
use Illuminate\Database\Seeder;

class DatabaseSeeder extends Seeder
{
    public function run(): void
    {
        $this->rbac();
        $this->plans();
        $this->admin();
    }

    private function rbac(): void
    {
        $perms = [
            'files.manage' => 'Upload, process and delete own files', 'billing.manage' => 'Manage own subscription',
            'support.respond' => 'Respond to support tickets', 'users.manage' => 'Manage users', 'plans.manage' => 'Manage plans and pricing',
            'tools.manage' => 'Enable/disable tools', 'settings.manage' => 'Change system settings', 'ai.manage' => 'Configure AI providers',
            'audit.view' => 'View audit logs', 'payments.view' => 'View payments', 'roles.super' => 'Grant super admin',
            'org.members.manage' => 'Invite/remove organisation members', 'org.files.delete' => 'Delete organisation files', 'org.files.view' => 'View organisation files',
        ];
        foreach ($perms as $slug => $desc) {
            Permission::updateOrCreate(['slug' => $slug], ['description' => $desc]);
        }
        $roles = [
            ['user', 'User', 'system', ['files.manage', 'billing.manage']],
            ['support', 'Support agent', 'system', ['files.manage', 'support.respond']],
            ['admin', 'Administrator', 'system', ['files.manage', 'support.respond', 'users.manage', 'plans.manage', 'tools.manage', 'settings.manage', 'ai.manage', 'audit.view', 'payments.view']],
            ['super_admin', 'Super administrator', 'system', array_keys($perms)],
            ['org_owner', 'Organisation owner', 'organisation', ['org.members.manage', 'org.files.delete', 'org.files.view']],
            ['org_admin', 'Organisation admin', 'organisation', ['org.members.manage', 'org.files.delete', 'org.files.view']],
            ['org_member', 'Organisation member', 'organisation', ['org.files.view']],
            ['org_viewer', 'Organisation viewer', 'organisation', ['org.files.view']],
        ];
        foreach ($roles as [$slug, $name, $scope, $p]) {
            $role = Role::updateOrCreate(['slug' => $slug], ['name' => $name, 'scope' => $scope]);
            $role->permissions()->sync(Permission::whereIn('slug', $p)->pluck('id'));
        }
    }

    /** Default commercial plans. Prices are business defaults and are editable in Admin → Plans. */
    private function plans(): void
    {
        $plans = [
            ['free', 'Free', 'Essential metadata and PDF tools for occasional use.', 0, 0, 0, null,
                ['max_file_mb' => 25, 'daily_jobs' => 25, 'monthly_credits' => 100, 'batch_size' => 1, 'api_requests_per_minute' => 10, 'retention_hours' => 2, 'storage_mb' => 500, 'seats' => 1],
                ['Metadata viewer & removal', 'Core PDF tools', 'Image tools', 'Files deleted after 2 hours']],
            ['starter', 'Starter', 'For professionals who work with files every day.', 1, 900, 9000, ['NGN' => ['monthly' => 950000, 'yearly' => 9500000]],
                ['max_file_mb' => 100, 'daily_jobs' => 200, 'monthly_credits' => 1000, 'batch_size' => 10, 'api_requests_per_minute' => 30, 'retention_hours' => 24, 'storage_mb' => 5000, 'seats' => 1],
                ['Metadata editing', 'PDF conversion & compression', 'Redaction', 'Batches of 10 files', 'API access']],
            ['professional', 'Professional', 'Advanced document intelligence, OCR and AI.', 2, 2400, 24000, ['NGN' => ['monthly' => 2400000, 'yearly' => 24000000]],
                ['max_file_mb' => 500, 'daily_jobs' => 1000, 'monthly_credits' => 5000, 'batch_size' => 100, 'api_requests_per_minute' => 60, 'retention_hours' => 72, 'storage_mb' => 25000, 'seats' => 1],
                ['Everything in Starter', 'OCR', 'AI Studio', 'Advanced PDF editing', 'Digital signatures', 'Batches of 100 files']],
            ['business', 'Business', 'Team workspaces, shared files and audit logs.', 3, 5900, 59000, ['NGN' => ['monthly' => 5900000, 'yearly' => 59000000]],
                ['max_file_mb' => 2048, 'daily_jobs' => 5000, 'monthly_credits' => 25000, 'batch_size' => 500, 'api_requests_per_minute' => 240, 'retention_hours' => 168, 'storage_mb' => 200000, 'seats' => 25],
                ['Everything in Professional', 'Organisation workspace', 'Shared files', 'Team roles', 'Audit logs', 'Higher API limits', 'Priority processing queue']],
            ['enterprise', 'Enterprise', 'Custom quotas, private deployment and SLA.', 4, 0, 0, null,
                ['max_file_mb' => 2048, 'daily_jobs' => 0, 'monthly_credits' => 100000, 'batch_size' => 1000, 'api_requests_per_minute' => 1000, 'retention_hours' => 720, 'storage_mb' => 0, 'seats' => 0],
                ['Custom quotas', 'Dedicated or private infrastructure', 'Enterprise API', 'SLA', 'Advanced security reviews', 'Custom integrations']],
        ];
        foreach ($plans as [$slug, $name, $desc, $tier, $m, $y, $prices, $limits, $features]) {
            Plan::updateOrCreate(['slug' => $slug], ['name' => $name, 'description' => $desc, 'tier' => $tier, 'price_monthly_minor' => $m,
                'price_yearly_minor' => $y, 'currency' => 'USD', 'prices' => $prices, 'limits' => $limits, 'features' => $features,
                'is_public' => true, 'is_active' => true]);
        }
    }

    /** First super admin from environment (never a hard-coded default password). */
    private function admin(): void
    {
        $email = env('ADMIN_EMAIL');
        $password = env('ADMIN_PASSWORD');
        if (! $email || ! $password) {
            $this->command?->warn('ADMIN_EMAIL / ADMIN_PASSWORD not set — no admin account created.');

            return;
        }
        $u = User::firstOrNew(['email' => strtolower($email)]);
        $u->fill(['name' => env('ADMIN_NAME', 'Platform Administrator'), 'password' => $password]);
        $u->role = 'super_admin';
        $u->email_verified_at ??= now();
        $u->save();
    }
}
