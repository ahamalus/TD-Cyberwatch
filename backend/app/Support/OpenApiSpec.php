<?php

namespace App\Support;

use App\Services\ToolRegistry;

/** OpenAPI 3.1 document for the public developer API, generated from the live tool registry. */
final class OpenApiSpec
{
    public static function build(): array
    {
        $tools = array_values(array_filter(app(ToolRegistry::class)->all(), fn ($t) => $t['enabled']));
        $err = ['$ref' => '#/components/responses/Error'];

        return [
            'openapi' => '3.1.0',
            'info' => ['title' => 'TrustData MetaStudio API', 'version' => '1.0.0',
                'description' => "File intelligence, metadata, PDF, conversion, media, AI and forensics operations.\n\n"
                    ."Authenticate with `Authorization: Bearer <api key>`. Keys starting `tdms_test_` use the sandbox (no credits charged, 2 MB limit, 1 h retention).\n\n"
                    ."Workflow: upload files → create a job with a tool slug → poll the job → download outputs."],
            'servers' => [['url' => rtrim(config('app.url'), '/').'/api/public/v1']],
            'security' => [['bearerAuth' => []]],
            'tags' => [['name' => 'Files'], ['name' => 'Jobs'], ['name' => 'Tools'], ['name' => 'Account']],
            'paths' => [
                '/tools' => ['get' => ['tags' => ['Tools'], 'summary' => 'List tools available to your plan', 'operationId' => 'listTools',
                    'responses' => ['200' => ['description' => 'Tools', 'content' => ['application/json' => ['schema' => ['type' => 'object',
                        'properties' => ['data' => ['type' => 'array', 'items' => ['$ref' => '#/components/schemas/Tool']]]]]]], '401' => $err]]],
                '/files' => ['post' => ['tags' => ['Files'], 'summary' => 'Upload a file', 'operationId' => 'uploadFile',
                    'requestBody' => ['required' => true, 'content' => ['multipart/form-data' => ['schema' => ['type' => 'object', 'required' => ['file'],
                        'properties' => ['file' => ['type' => 'string', 'format' => 'binary']]]]]],
                    'responses' => ['201' => ['description' => 'Stored', 'content' => ['application/json' => ['schema' => ['type' => 'object', 'properties' => ['data' => ['$ref' => '#/components/schemas/File']]]]]],
                        '413' => $err, '415' => $err, '422' => $err]]],
                '/files/{uuid}' => [
                    'get' => ['tags' => ['Files'], 'summary' => 'Get a file', 'operationId' => 'getFile', 'parameters' => [['$ref' => '#/components/parameters/uuid']],
                        'responses' => ['200' => ['description' => 'File', 'content' => ['application/json' => ['schema' => ['type' => 'object', 'properties' => ['data' => ['$ref' => '#/components/schemas/File']]]]]], '404' => $err]],
                    'delete' => ['tags' => ['Files'], 'summary' => 'Delete a file', 'operationId' => 'deleteFile', 'parameters' => [['$ref' => '#/components/parameters/uuid']],
                        'responses' => ['204' => ['description' => 'Deleted'], '404' => $err]],
                ],
                '/jobs' => ['post' => ['tags' => ['Jobs'], 'summary' => 'Create a processing job', 'operationId' => 'createJob',
                    'requestBody' => ['required' => true, 'content' => ['application/json' => ['schema' => ['type' => 'object', 'required' => ['tool', 'files'],
                        'properties' => ['tool' => ['type' => 'string', 'enum' => array_column($tools, 'slug')], 'files' => ['type' => 'array', 'items' => ['type' => 'string', 'format' => 'uuid']],
                            'params' => ['type' => 'object', 'description' => 'Tool-specific parameters; see GET /tools for each tool\'s params schema.']]],
                        'example' => ['tool' => 'compress-pdf', 'files' => ['3f1c…'], 'params' => ['level' => 'high']]]]],
                    'responses' => ['202' => ['description' => 'Accepted', 'content' => ['application/json' => ['schema' => ['type' => 'object', 'properties' => ['data' => ['$ref' => '#/components/schemas/Job']]]]]],
                        '403' => $err, '404' => $err, '415' => $err, '422' => $err, '429' => $err]]],
                '/jobs/{uuid}' => ['get' => ['tags' => ['Jobs'], 'summary' => 'Get job status and result', 'operationId' => 'getJob', 'parameters' => [['$ref' => '#/components/parameters/uuid']],
                    'responses' => ['200' => ['description' => 'Job', 'content' => ['application/json' => ['schema' => ['type' => 'object', 'properties' => ['data' => ['$ref' => '#/components/schemas/Job']]]]]], '404' => $err]]],
                '/jobs/{uuid}/outputs/{fileUuid}' => ['get' => ['tags' => ['Jobs'], 'summary' => 'Download an output file', 'operationId' => 'downloadOutput',
                    'parameters' => [['$ref' => '#/components/parameters/uuid'], ['name' => 'fileUuid', 'in' => 'path', 'required' => true, 'schema' => ['type' => 'string', 'format' => 'uuid']]],
                    'responses' => ['200' => ['description' => 'Binary file', 'content' => ['application/octet-stream' => ['schema' => ['type' => 'string', 'format' => 'binary']]]], '404' => $err]]],
                '/usage' => ['get' => ['tags' => ['Account'], 'summary' => 'Credits, quotas and request counts', 'operationId' => 'getUsage',
                    'responses' => ['200' => ['description' => 'Usage', 'content' => ['application/json' => ['schema' => ['$ref' => '#/components/schemas/Usage']]]]]]],
            ],
            'components' => [
                'securitySchemes' => ['bearerAuth' => ['type' => 'http', 'scheme' => 'bearer', 'description' => 'API key (tdms_live_… or tdms_test_…)']],
                'parameters' => ['uuid' => ['name' => 'uuid', 'in' => 'path', 'required' => true, 'schema' => ['type' => 'string', 'format' => 'uuid']]],
                'responses' => ['Error' => ['description' => 'Error', 'content' => ['application/json' => ['schema' => ['$ref' => '#/components/schemas/Error']]]]],
                'schemas' => [
                    'Error' => ['type' => 'object', 'properties' => ['message' => ['type' => 'string'], 'code' => ['type' => 'string',
                        'enum' => ['unauthenticated', 'forbidden', 'plan_required', 'not_found', 'file_too_large', 'unsupported_format', 'validation_failed',
                            'quota_exceeded', 'rate_limited', 'tool_unavailable', 'malware_detected']], 'errors' => ['type' => 'object']]],
                    'File' => ['type' => 'object', 'properties' => ['uuid' => ['type' => 'string'], 'name' => ['type' => 'string'], 'kind' => ['type' => 'string'],
                        'size' => ['type' => 'integer'], 'mime' => ['type' => 'string'], 'format' => ['type' => 'string'], 'family' => ['type' => 'string'],
                        'extension_mismatch' => ['type' => 'boolean'], 'sha256' => ['type' => 'string'], 'scan_status' => ['type' => 'string'],
                        'expires_at' => ['type' => 'string', 'format' => 'date-time'], 'download_url' => ['type' => 'string']]],
                    'Job' => ['type' => 'object', 'properties' => ['uuid' => ['type' => 'string'], 'tool' => ['type' => 'string'],
                        'status' => ['type' => 'string', 'enum' => ['pending', 'validating', 'queued', 'processing', 'verifying', 'completed', 'failed', 'cancelled', 'expired']],
                        'progress' => ['type' => 'integer'], 'result' => ['type' => ['object', 'null']], 'warnings' => ['type' => 'array', 'items' => ['type' => 'string']],
                        'error' => ['type' => ['object', 'null'], 'properties' => ['code' => ['type' => 'string'], 'message' => ['type' => 'string']]],
                        'inputs' => ['type' => 'array', 'items' => ['$ref' => '#/components/schemas/File']], 'outputs' => ['type' => 'array', 'items' => ['$ref' => '#/components/schemas/File']],
                        'credits_charged' => ['type' => 'integer'], 'duration_ms' => ['type' => ['integer', 'null']]]],
                    'Tool' => ['type' => 'object', 'properties' => ['slug' => ['type' => 'string'], 'name' => ['type' => 'string'], 'category' => ['type' => 'string'],
                        'description' => ['type' => 'string'], 'accepts' => ['type' => 'array', 'items' => ['type' => 'string']], 'min_files' => ['type' => 'integer'],
                        'max_files' => ['type' => 'integer'], 'plan' => ['type' => 'string'], 'credits' => ['type' => 'integer'], 'params' => ['type' => 'array', 'items' => ['type' => 'object']]]],
                    'Usage' => ['type' => 'object', 'properties' => ['plan' => ['type' => 'string'], 'credits_balance' => ['type' => 'integer'], 'jobs_today' => ['type' => 'integer'],
                        'daily_limit' => ['type' => 'integer'], 'rate_limit_per_minute' => ['type' => 'integer'], 'requests_today' => ['type' => 'integer']]],
                ],
            ],
            'x-webhooks' => ['events' => ['job.completed', 'job.failed', 'batch.completed', 'signature.completed'],
                'signature' => 'X-MetaStudio-Signature: t=<unix>,v1=<hex HMAC-SHA256(secret, "<t>.<raw body>")>'],
        ];
    }
}
