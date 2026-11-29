<?php

return [
    'processing' => [
        'url' => env('PROCESSING_URL', 'http://127.0.0.1:8100'),
        'token' => env('PROCESSING_TOKEN'),
        'timeout' => (int) env('PROCESSING_TIMEOUT', 900),
        // Shared volume mounted by both Laravel and the processing service
        'storage_root' => env('PROCESSING_STORAGE_ROOT', storage_path('app/private/shared')),
    ],

    'uploads' => [
        'absolute_max_mb' => (int) env('UPLOAD_ABSOLUTE_MAX_MB', 2048),
        'blocked_formats' => ['exe', 'elf'],
        'allowed_families' => ['image', 'pdf', 'office', 'audio', 'video', 'text', 'archive', 'other'],
    ],

    'malware' => [
        // ClamAV clamd socket, e.g. unix:///var/run/clamav/clamd.ctl or tcp://clamav:3310. Empty = not scanned.
        'clamd' => env('CLAMD_SOCKET'),
        'fail_closed' => (bool) env('CLAMD_FAIL_CLOSED', false),
    ],

    'retention' => [
        'guest_hours' => 1,
        'default_hours' => (int) env('RETENTION_DEFAULT_HOURS', 24),
        'download_link_minutes' => (int) env('DOWNLOAD_LINK_MINUTES', 15),
        'account_deletion_grace_days' => 14,
    ],

    'queues' => [
        // plan tier -> queue name (workers consume high,default,low)
        'by_plan' => ['free' => 'low', 'starter' => 'default', 'professional' => 'default', 'business' => 'high', 'enterprise' => 'high'],
        'max_attempts' => 3,
    ],

    'billing' => [
        'default_gateway' => env('BILLING_DEFAULT_GATEWAY', 'paystack'),
        'gateways' => [
            'paystack' => [
                'secret' => env('PAYSTACK_SECRET_KEY'),
                'base_url' => env('PAYSTACK_BASE_URL', 'https://api.paystack.co'),
                'currencies' => ['NGN', 'USD', 'GHS', 'ZAR', 'KES'],
            ],
            'stripe' => [
                'secret' => env('STRIPE_SECRET_KEY'),
                'webhook_secret' => env('STRIPE_WEBHOOK_SECRET'),
                'base_url' => env('STRIPE_BASE_URL', 'https://api.stripe.com'),
                'currencies' => ['USD', 'EUR', 'GBP'],
            ],
        ],
        'credit_packs' => [
            '100' => ['credits' => 100, 'prices' => ['USD' => 500, 'NGN' => 750000]],
            '500' => ['credits' => 500, 'prices' => ['USD' => 2000, 'NGN' => 3000000]],
            '2000' => ['credits' => 2000, 'prices' => ['USD' => 6500, 'NGN' => 9750000]],
        ],
        // Tax rates by currency, e.g. TAX_RATES="NGN:7.5,GBP:20" (percent). Empty = no tax added. Confirm rates with your tax adviser.
        'tax_rates' => collect(explode(',', (string) env('TAX_RATES', '')))->filter()->mapWithKeys(function ($pair) {
            [$cur, $rate] = array_pad(explode(':', trim($pair)), 2, 0);

            return [strtoupper(trim($cur)) => (float) $rate];
        })->all(),
        'invoice_prefix' => env('INVOICE_PREFIX', 'TDMS'),
        'company' => [
            'name' => env('BILLING_COMPANY_NAME', 'TrustData'),
            'address' => env('BILLING_COMPANY_ADDRESS', ''),
            'tax_id' => env('BILLING_COMPANY_TAX_ID', ''),
        ],
    ],

    'ai' => [
        // Provider configured directly on the processing service (MS_AI_PROVIDER); Admin → AI providers takes precedence.
        'processing_default_provider' => env('MS_AI_PROVIDER', 'none'),
    ],

    'frontend_url' => env('FRONTEND_URL', env('APP_URL')),
];
