<?php

declare(strict_types=1);

namespace KeroGuard\Http;

use KeroGuard\Config\SiteConfig;

/**
 * Dynamic CORS guard for `/kg/challenge` and `/kg/verify`.
 *
 * Rules per `.agents/rules/security-crypto-apache.md`:
 * - Validates `Origin` with `Uri\WhatWg\Url` against `SiteConfig::$allowedOrigins`.
 * - NEVER emits `Access-Control-Allow-Origin: *` on dynamic endpoints.
 * - ALWAYS emits `Vary: Origin`.
 * - Answers `OPTIONS` preflight with `Access-Control-Max-Age: 600`.
 */
final class CorsGuard
{
    /**
     * @return array<string, string>
     */
    public static function headersForAllowedOrigin(string $normalizedOrigin): array
    {
        return [
            'Access-Control-Allow-Origin' => $normalizedOrigin,
            'Vary' => 'Origin',
            'Cache-Control' => 'no-store',
        ];
    }

    public static function validateOriginForSite(?string $originHeader, SiteConfig $site): ?string
    {
        if ($originHeader === null) {
            return null;
        }
        $normalized = OriginValidator::normalize($originHeader);
        if ($normalized === null || !OriginValidator::isAllowed($normalized, $site->allowedOrigins)) {
            return null;
        }
        return $normalized;
    }

    /**
     * @param list<string> $allAllowedOrigins
     */
    public static function handlePreflight(?string $originHeader, array $allAllowedOrigins): HttpResponse
    {
        if ($originHeader === null) {
            return new HttpResponse(403, ['v' => 1, 'error' => 'origin_required'], ['Vary' => 'Origin']);
        }
        $normalized = OriginValidator::normalize($originHeader);
        if ($normalized === null || !OriginValidator::isAllowed($normalized, $allAllowedOrigins)) {
            return new HttpResponse(403, ['v' => 1, 'error' => 'origin_not_allowed'], ['Vary' => 'Origin']);
        }

        return new HttpResponse(
            statusCode: 204,
            body: null,
            headers: [
                'Access-Control-Allow-Origin' => $normalized,
                'Access-Control-Allow-Methods' => 'POST, OPTIONS',
                'Access-Control-Allow-Headers' => 'Content-Type',
                'Access-Control-Max-Age' => '600',
                'Vary' => 'Origin',
            ],
        );
    }
}
