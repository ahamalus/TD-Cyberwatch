<?php

namespace App\Support;

/**
 * Content-based type detection (mirrors processing/app/detect.py). Client MIME types and extensions are never trusted.
 */
class FileTypeDetector
{
    private const SIGS = [
        ['%PDF-', 'pdf', 'application/pdf', 'pdf'],
        ["\xFF\xD8\xFF", 'jpeg', 'image/jpeg', 'image'],
        ["\x89PNG\r\n\x1A\n", 'png', 'image/png', 'image'],
        ['GIF87a', 'gif', 'image/gif', 'image'],
        ['GIF89a', 'gif', 'image/gif', 'image'],
        ["II*\x00", 'tiff', 'image/tiff', 'image'],
        ["MM\x00*", 'tiff', 'image/tiff', 'image'],
        ['BM', 'bmp', 'image/bmp', 'image'],
        ['ID3', 'mp3', 'audio/mpeg', 'audio'],
        ['fLaC', 'flac', 'audio/flac', 'audio'],
        ['OggS', 'ogg', 'audio/ogg', 'audio'],
        ["\x1A\x45\xDF\xA3", 'mkv', 'video/x-matroska', 'video'],
        ["\xD0\xCF\x11\xE0\xA1\xB1\x1A\xE1", 'ole', 'application/x-ole-storage', 'office'],
        ["\x1F\x8B", 'gzip', 'application/gzip', 'archive'],
        ["7z\xBC\xAF\x27\x1C", '7z', 'application/x-7z-compressed', 'archive'],
        ['Rar!', 'rar', 'application/vnd.rar', 'archive'],
        ['MZ', 'exe', 'application/x-msdownload', 'executable'],
        ["\x7FELF", 'elf', 'application/x-executable', 'executable'],
        ["\xCA\xFE\xBA\xBE", 'macho', 'application/x-mach-binary', 'executable'],
        ["\xCF\xFA\xED\xFE", 'macho', 'application/x-mach-binary', 'executable'],
        ['#!', 'script', 'text/x-shellscript', 'executable'],
    ];

    public const EXTENSIONS = [
        'jpeg' => ['jpg', 'jpeg', 'jpe', 'jfif'], 'png' => ['png'], 'gif' => ['gif'], 'tiff' => ['tif', 'tiff'],
        'webp' => ['webp'], 'bmp' => ['bmp'], 'heic' => ['heic', 'heif'], 'heif' => ['heif', 'heic'], 'avif' => ['avif'],
        'pdf' => ['pdf'], 'docx' => ['docx', 'docm'], 'xlsx' => ['xlsx', 'xlsm'], 'pptx' => ['pptx', 'pptm'],
        'epub' => ['epub'], 'zip' => ['zip'], 'mp3' => ['mp3'], 'wav' => ['wav'], 'flac' => ['flac'], 'ogg' => ['ogg', 'oga', 'opus'],
        'm4a' => ['m4a', 'aac', 'm4b'], 'aac' => ['aac'], 'mp4' => ['mp4', 'm4v'], 'mov' => ['mov', 'qt'], 'avi' => ['avi'],
        'mkv' => ['mkv', 'webm'], 'txt' => ['txt', 'text', 'log', 'md', 'csv'], 'html' => ['html', 'htm'],
        'ole' => ['doc', 'xls', 'ppt', 'msg'], 'odf' => ['odt', 'ods', 'odp'], 'svg' => ['svg'], 'xml' => ['xml'], 'json' => ['json'],
        'pkcs12' => ['p12', 'pfx'],
    ];

    /** @return array{format:string,mime:string,family:string} */
    public static function detect(string $path): array
    {
        $fh = fopen($path, 'rb');
        $head = $fh ? (string) fread($fh, 4096) : '';
        if ($fh) {
            fclose($fh);
        }
        if ($head === '') {
            return self::r('empty', 'application/x-empty', 'other');
        }
        if (str_starts_with($head, 'RIFF') && strlen($head) >= 12) {
            $kind = substr($head, 8, 4);
            if ($kind === 'WEBP') return self::r('webp', 'image/webp', 'image');
            if ($kind === 'WAVE') return self::r('wav', 'audio/wav', 'audio');
            if ($kind === 'AVI ') return self::r('avi', 'video/x-msvideo', 'video');
        }
        if (substr($head, 4, 4) === 'ftyp') {
            $brand = substr($head, 8, 4);
            return match ($brand) {
                'heic', 'heix' => self::r('heic', 'image/heic', 'image'),
                'mif1' => self::r('heif', 'image/heif', 'image'),
                'avif' => self::r('avif', 'image/avif', 'image'),
                'qt  ' => self::r('mov', 'video/quicktime', 'video'),
                'M4A ', 'M4B ' => self::r('m4a', 'audio/mp4', 'audio'),
                default => self::r('mp4', 'video/mp4', 'video'),
            };
        }
        $two = substr($head, 0, 2);
        if (in_array($two, ["\xFF\xFB", "\xFF\xF3", "\xFF\xF2"], true)) return self::r('mp3', 'audio/mpeg', 'audio');
        if (in_array($two, ["\xFF\xF1", "\xFF\xF9"], true)) return self::r('aac', 'audio/aac', 'audio');
        if (str_starts_with($head, "PK\x03\x04")) return self::zip($path);
        if (str_contains(substr($head, 0, 1024), '%PDF-')) return self::r('pdf', 'application/pdf', 'pdf');
        foreach (self::SIGS as [$sig, $fmt, $mime, $family]) {
            if (str_starts_with($head, $sig)) return self::r($fmt, $mime, $family);
        }
        // PKCS#12 is DER: SEQUENCE (0x30 0x82) ... version INTEGER 3
        if (str_starts_with($head, "\x30\x82") && substr($head, 4, 3) === "\x02\x01\x03") return self::r('pkcs12', 'application/x-pkcs12', 'other');

        return self::text($head);
    }

    private static function zip(string $path): array
    {
        $z = new \ZipArchive;
        if ($z->open($path, \ZipArchive::RDONLY) === true) {
            $mt = $z->getFromName('mimetype');
            if ($mt !== false) {
                $mt = trim(substr($mt, 0, 100));
                if ($mt === 'application/epub+zip') { $z->close(); return self::r('epub', $mt, 'office'); }
                if (str_starts_with($mt, 'application/vnd.oasis.opendocument')) { $z->close(); return self::r('odf', $mt, 'office'); }
            }
            if ($z->locateName('[Content_Types].xml') !== false) {
                $map = ['word/' => ['docx', 'application/vnd.openxmlformats-officedocument.wordprocessingml.document'],
                    'xl/' => ['xlsx', 'application/vnd.openxmlformats-officedocument.spreadsheetml.sheet'],
                    'ppt/' => ['pptx', 'application/vnd.openxmlformats-officedocument.presentationml.presentation']];
                for ($i = 0; $i < min($z->numFiles, 2000); $i++) {
                    $name = $z->getNameIndex($i);
                    foreach ($map as $prefix => [$fmt, $mime]) {
                        if (str_starts_with($name, $prefix)) { $z->close(); return self::r($fmt, $mime, 'office'); }
                    }
                }
            }
            $z->close();
        }

        return self::r('zip', 'application/zip', 'archive');
    }

    private static function text(string $head): array
    {
        if (! mb_check_encoding($head, 'UTF-8') && ! mb_check_encoding(substr($head, 0, -3), 'UTF-8')) {
            return self::r('binary', 'application/octet-stream', 'other');
        }
        if (str_contains($head, "\0")) return self::r('binary', 'application/octet-stream', 'other');
        $low = strtolower(ltrim($head));
        if (str_starts_with($low, '<!doctype html') || str_starts_with($low, '<html')) return self::r('html', 'text/html', 'text');
        if (str_starts_with($low, '<svg') || (str_starts_with($low, '<?xml') && str_contains(substr($low, 0, 500), '<svg'))) return self::r('svg', 'image/svg+xml', 'image');
        if (str_starts_with($low, '<?xml')) return self::r('xml', 'application/xml', 'text');
        if (str_starts_with($low, '{') || str_starts_with($low, '[')) return self::r('json', 'application/json', 'text');

        return self::r('txt', 'text/plain', 'text');
    }

    public static function extensionMatches(string $format, string $filename): ?bool
    {
        $ext = strtolower(pathinfo($filename, PATHINFO_EXTENSION));
        if (! isset(self::EXTENSIONS[$format])) {
            return null;
        }

        return in_array($ext, self::EXTENSIONS[$format], true);
    }

    private static function r(string $f, string $m, string $fam): array
    {
        return ['format' => $f, 'mime' => $m, 'family' => $fam];
    }
}
