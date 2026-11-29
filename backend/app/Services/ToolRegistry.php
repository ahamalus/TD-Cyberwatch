<?php

namespace App\Services;

use App\Exceptions\ApiException;
use App\Models\Plan;
use App\Models\ProcessingTool;
use Illuminate\Support\Facades\Cache;

/** Tool definitions = config/tools.php merged with admin overrides in processing_tools. */
class ToolRegistry
{
    public const PLAN_ORDER = ['free' => 0, 'starter' => 1, 'professional' => 2, 'business' => 3, 'enterprise' => 4];

    public function all(): array
    {
        $overrides = Cache::remember('tool-overrides', 60, fn () => ProcessingTool::all()->keyBy('slug')->toArray());
        $tools = [];
        foreach (config('tools.tools') as $slug => $def) {
            $o = $overrides[$slug] ?? null;
            $tools[$slug] = $this->normalise($slug, $def, $o);
        }

        return $tools;
    }

    public function find(string $slug): ?array
    {
        return $this->all()[$slug] ?? null;
    }

    public function findOrFail(string $slug): array
    {
        $tool = $this->find($slug);
        if (! $tool) {
            throw new ApiException("Unknown tool '{$slug}'.", 'not_found', 404);
        }
        if (! $tool['enabled']) {
            throw new ApiException("{$tool['name']} is temporarily unavailable.", 'tool_unavailable', 503);
        }

        return $tool;
    }

    public function internal(string $slug): array
    {
        $def = config("tools.internal.$slug") ?? throw new ApiException('Unknown internal tool.', 'not_found', 404);

        return $this->normalise($slug, $def + ['name' => $slug, 'category' => 'internal', 'plan' => 'free', 'credits' => 0, 'params' => []], null);
    }

    public function categories(): array
    {
        return config('tools.categories');
    }

    public static function planAllows(string $userPlan, string $required): bool
    {
        return (self::PLAN_ORDER[$userPlan] ?? 0) >= (self::PLAN_ORDER[$required] ?? 0);
    }

    public function forPlan(Plan $plan): array
    {
        return array_map(fn ($t) => $t + ['allowed' => self::planAllows($plan->slug, $t['plan'])], $this->all());
    }

    private function normalise(string $slug, array $d, ?array $o): array
    {
        return [
            'slug' => $slug,
            'name' => $d['name'],
            'category' => $d['category'],
            'operation' => $d['operation'],
            'icon' => $d['icon'] ?? 'file',
            'description' => $d['description'] ?? '',
            'accepts' => $d['accepts'] ?? ['*'],
            'min_files' => $d['min_files'] ?? 1,
            'max_files' => $d['max_files'] ?? 1,
            'plan' => $o['min_plan'] ?? $d['plan'] ?? 'free',
            'credits' => (int) ($o['credit_cost'] ?? $d['credits'] ?? 1),
            'ui' => $d['ui'] ?? 'generic',
            'popular' => (bool) ($d['popular'] ?? false),
            'ai' => (bool) ($d['ai'] ?? false),
            'related' => $d['related'] ?? [],
            'authorisation_notice' => (bool) ($d['authorisation_notice'] ?? false),
            'params' => $d['params'] ?? [],
            'fixed_params' => $d['fixed_params'] ?? [],
            'enabled' => $o === null ? true : (bool) $o['enabled'],
        ];
    }

    /** Public representation (no internal operation names). */
    public static function present(array $tool): array
    {
        unset($tool['operation'], $tool['fixed_params']);

        return $tool;
    }

    /** Remove params flagged secret (passwords) before persisting. */
    public static function stripSecrets(array $tool, array $params): array
    {
        foreach ($tool['params'] as $p) {
            if (! empty($p['secret'])) {
                unset($params[$p['key']]);
            }
        }
        unset($params['password']);

        return $params;
    }

    /** Validate and coerce user params against the tool schema. Unknown keys are dropped. */
    public static function validateParams(array $tool, array $params): array
    {
        $out = [];
        foreach ($tool['params'] as $p) {
            $key = $p['key'];
            $has = array_key_exists($key, $params) && $params[$key] !== null && $params[$key] !== '';
            if (! $has) {
                if (! empty($p['required'])) {
                    throw new ApiException("'".($p['label'] ?? $key)."' is required.", 'validation_failed', 422, ['errors' => ["params.$key" => ['Required.']]]);
                }
                continue;
            }
            $v = $params[$key];
            switch ($p['type']) {
                case 'number':
                    if (! is_numeric($v)) {
                        throw new ApiException("'".($p['label'] ?? $key)."' must be a number.", 'validation_failed', 422);
                    }
                    $v = $v + 0;
                    if (isset($p['min']) && $v < $p['min'] || isset($p['max']) && $v > $p['max']) {
                        throw new ApiException("'".($p['label'] ?? $key)."' must be between {$p['min']} and {$p['max']}.", 'validation_failed', 422);
                    }
                    break;
                case 'boolean':
                    $v = filter_var($v, FILTER_VALIDATE_BOOLEAN);
                    break;
                case 'select':
                    if (! in_array((string) $v, array_map('strval', $p['options']), true)) {
                        throw new ApiException("Invalid option for '".($p['label'] ?? $key)."'.", 'validation_failed', 422);
                    }
                    break;
                case 'list':
                    $v = is_array($v) ? array_values(array_filter(array_map(fn ($x) => mb_substr((string) $x, 0, 500), $v), fn ($x) => $x !== '')) : [mb_substr((string) $v, 0, 500)];
                    if (! empty($p['options']) && array_diff($v, $p['options'])) {
                        throw new ApiException("Invalid option for '".($p['label'] ?? $key)."'.", 'validation_failed', 422);
                    }
                    $v = array_slice($v, 0, 200);
                    break;
                case 'json': case 'permissions': case 'replacements':
                    if (! is_array($v)) {
                        throw new ApiException("'$key' must be an object or list.", 'validation_failed', 422);
                    }
                    if (strlen(json_encode($v)) > 512 * 1024) {
                        throw new ApiException("'$key' is too large.", 'validation_failed', 422);
                    }
                    break;
                case 'color':
                    if (! preg_match('/^#[0-9a-fA-F]{6}$/', (string) $v)) {
                        throw new ApiException('Colours must be in #RRGGBB format.', 'validation_failed', 422);
                    }
                    break;
                default: // text, textarea, pages, password
                    if (! is_scalar($v)) {
                        throw new ApiException("'$key' must be text.", 'validation_failed', 422);
                    }
                    $v = mb_substr((string) $v, 0, $p['type'] === 'textarea' ? 5000 : 1000);
            }
            $out[$key] = $v;
        }

        return array_merge($out, $tool['fixed_params']);
    }
}
