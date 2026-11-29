<?php

namespace App\Support;

use Illuminate\Support\Str;

final class Filename
{
    /** Strip paths, control chars and dangerous characters; keep it readable and bounded. */
    public static function sanitize(?string $name, string $default = 'file'): string
    {
        $name = (string) $name;
        $name = str_replace(["\0", '\\'], ['', '/'], $name);
        $name = basename($name);
        $name = preg_replace('/[\x00-\x1F\x7F]/u', '', $name) ?? '';
        $name = preg_replace('/[^\p{L}\p{N}._\- ()\[\]]+/u', '_', $name) ?? '';
        $name = trim($name, " ._");
        if ($name === '') {
            $name = $default;
        }

        return Str::limit($name, 180, '');
    }
}
