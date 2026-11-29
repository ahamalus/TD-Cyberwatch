<?php

namespace App\Support;

/** SSRF protection for outbound requests to user-supplied URLs (webhooks). */
final class SafeUrl
{
    public static function isPublicHttps(string $url, bool $allowHttp = false): bool
    {
        $p = parse_url($url);
        if (! $p || empty($p['host']) || ! in_array($p['scheme'] ?? '', $allowHttp ? ['https', 'http'] : ['https'], true)) {
            return false;
        }
        if (isset($p['user']) || isset($p['pass'])) {
            return false;
        }
        if (isset($p['port']) && ! in_array((int) $p['port'], [443, 80, 8443], true)) {
            return false;
        }
        $host = trim($p['host'], '[]');
        $ips = filter_var($host, FILTER_VALIDATE_IP) ? [$host] : array_merge(
            array_column(@dns_get_record($host, DNS_A) ?: [], 'ip'),
            array_column(@dns_get_record($host, DNS_AAAA) ?: [], 'ipv6'),
        );
        if (! $ips) {
            return false;
        }
        foreach ($ips as $ip) {
            if (! filter_var($ip, FILTER_VALIDATE_IP, FILTER_FLAG_NO_PRIV_RANGE | FILTER_FLAG_NO_RES_RANGE)) {
                return false;
            }
            if (str_starts_with($ip, '100.64.') || str_starts_with($ip, '169.254.') || str_starts_with(strtolower($ip), 'fe80')
                || str_starts_with(strtolower($ip), 'fc') || str_starts_with(strtolower($ip), 'fd') || $ip === '::1') {
                return false;
            }
        }

        return true;
    }
}
