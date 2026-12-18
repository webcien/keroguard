<?php

declare(strict_types=1);

namespace KeroGuard\Http;

use Uri\WhatWg\Url;

final class OriginValidator
{
    /**
     * Normalizes an HTTP/HTTPS Origin header via WHATWG URL parsing (PHP 8.5+/8.6).
     * Returns null if invalid, non-HTTP(S), or containing userinfo/path/query/fragment.
     */
    public static function normalize(string $origin): ?string
    {
        $trimmed = trim($origin);
        if ($trimmed === '' || $trimmed === 'null') {
            return null;
        }

        $url = Url::parse($trimmed);
        if ($url === null) {
            return null;
        }

        $scheme = $url->getScheme();
        if ($scheme !== 'http' && $scheme !== 'https') {
            return null;
        }

        $host = $url->getAsciiHost();
        if ($host === null || $host === '') {
            return null;
        }

        if ($url->getUsername() !== null || $url->getPassword() !== null) {
            return null;
        }

        if ($url->getPath() !== '/' || $url->getQuery() !== null || $url->getFragment() !== null) {
            return null;
        }

        $port = $url->getPort();
        $defaultPort = $scheme === 'https' ? 443 : 80;
        if ($port !== null && $port !== $defaultPort) {
            return sprintf('%s://%s:%d', $scheme, $host, $port);
        }

        return sprintf('%s://%s', $scheme, $host);
    }

    /**
     * @param list<string> $allowedOrigins
     */
    public static function isAllowed(string $origin, array $allowedOrigins): bool
    {
        $normalized = self::normalize($origin);
        if ($normalized === null) {
            return false;
        }

        foreach ($allowedOrigins as $allowed) {
            $normAllowed = self::normalize($allowed);
            if ($normAllowed !== null && hash_equals($normAllowed, $normalized)) {
                return true;
            }
        }

        return false;
    }
}
