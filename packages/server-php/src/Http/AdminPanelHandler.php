<?php

declare(strict_types=1);

namespace KeroGuard\Http;

use JsonException;
use SensitiveParameter;
use KeroGuard\Config\ActionPolicy;
use KeroGuard\Config\SiteConfig;
use KeroGuard\Crypto\PowVerifier;
use KeroGuard\Protocol;
use KeroGuard\Storage\ShadowStatsStore;
use KeroGuard\Storage\SqliteTenantRegistryStore;

/**
 * Optional, disable-by-default authenticated Admin Micro-Panel handler (PHP 8.6).
 *
 * Security invariants:
 * - Disabled unless explicitly enabled (`$enabled === true` AND non-empty `$adminKey`).
 * - Constant-time Bearer authentication (`hash_equals`).
 * - NEVER exposes `master.key`, `secretHash`, or raw traces.
 * - Exposes ONLY 30-day anonymous subgroup/reason/recovery aggregates from `ShadowStatsStore`.
 */
final readonly class AdminPanelHandler
{
    private const string SITE_ID_PATTERN = '/^[a-z0-9][a-z0-9_-]{2,47}$/';

    public function __construct(
        private bool $enabled,
        #[SensitiveParameter]
        private string $adminKey,
        private SqliteTenantRegistryStore $registryStore,
        private ShadowStatsStore $shadowStats,
    ) {}

    public function handle(
        string $method,
        ?string $authorizationHeader,
        string $rawBody = '',
        ?string $siteFilter = null,
    ): HttpResponse {
        $baseHeaders = [
            'Cache-Control' => 'no-store',
            'X-Frame-Options' => 'DENY',
            'X-Content-Type-Options' => 'nosniff',
        ];

        if (!$this->enabled) {
            return new HttpResponse(404, ['v' => Protocol::VERSION, 'error' => 'admin_panel_disabled'], $baseHeaders);
        }

        if (
            $this->adminKey === ''
            || $authorizationHeader === null
            || !str_starts_with($authorizationHeader, 'Bearer ')
            || !hash_equals($this->adminKey, substr($authorizationHeader, 7))
        ) {
            return new HttpResponse(401, ['v' => Protocol::VERSION, 'error' => 'unauthorized'], $baseHeaders);
        }

        $verb = strtoupper($method);
        if ($verb === 'GET') {
            return $this->handleGet($siteFilter, $baseHeaders);
        }
        if ($verb === 'POST') {
            return $this->handleUpsertTenant($rawBody, $baseHeaders);
        }

        return new HttpResponse(405, ['v' => Protocol::VERSION, 'error' => 'method_not_allowed'], $baseHeaders);
    }

    /**
     * @param array<string, string> $headers
     */
    private function handleGet(?string $siteFilter, array $headers): HttpResponse
    {
        $registry = $this->registryStore->loadRegistry();
        $statsSite = is_string($siteFilter) && $siteFilter !== '' ? $siteFilter : null;

        $summary = $statsSite !== null
            ? $this->shadowStats->summaryForSite($statsSite)
            : ['subgroups' => [], 'reasons' => []];

        $totalSubgroupHits = 0;
        foreach ($summary['subgroups'] as $sg) {
            $totalSubgroupHits += $sg['total'];
        }
        $recoveryHits = $summary['reasons']['false_positive_recovery_triggered'] ?? 0;
        $recoveryRate = $totalSubgroupHits > 0 ? round($recoveryHits / $totalSubgroupHits, 4) : 0.0;

        return new HttpResponse(
            statusCode: 200,
            body: [
                'v' => Protocol::VERSION,
                'tenantCount' => $registry->count(),
                'statsSite' => $statsSite,
                'retentionDays' => 30,
                'aggregates' => [
                    'subgroups' => $summary['subgroups'],
                    'reasons' => $summary['reasons'],
                    'falsePositiveRecoveryCount' => $recoveryHits,
                    'falsePositiveRecoveryRate' => $recoveryRate,
                ],
            ],
            headers: $headers,
        );
    }

    /**
     * @param array<string, string> $headers
     */
    private function handleUpsertTenant(string $rawBody, array $headers): HttpResponse
    {
        if (strlen($rawBody) > Protocol::MAX_PAYLOAD_BYTES) {
            return new HttpResponse(413, ['v' => Protocol::VERSION, 'error' => 'payload_too_large'], $headers);
        }

        try {
            $data = json_decode($rawBody, true, 10, JSON_THROW_ON_ERROR);
        } catch (JsonException) {
            return new HttpResponse(400, ['v' => Protocol::VERSION, 'error' => 'invalid_json'], $headers);
        }

        if (!is_array($data)) {
            return new HttpResponse(400, ['v' => Protocol::VERSION, 'error' => 'invalid_payload'], $headers);
        }

        $siteId = is_string($data['siteId'] ?? null) ? trim($data['siteId']) : '';
        $originsRaw = $data['allowedOrigins'] ?? null;
        if (preg_match(self::SITE_ID_PATTERN, $siteId) !== 1 || !is_array($originsRaw)) {
            return new HttpResponse(400, ['v' => Protocol::VERSION, 'error' => 'invalid_site_or_origins'], $headers);
        }

        $allowedOrigins = [];
        foreach ($originsRaw as $o) {
            if (is_string($o)) {
                $norm = OriginValidator::normalize($o);
                if ($norm !== null) {
                    $allowedOrigins[] = $norm;
                }
            }
        }
        if ($allowedOrigins === []) {
            return new HttpResponse(400, ['v' => Protocol::VERSION, 'error' => 'invalid_origins'], $headers);
        }

        $existing = $this->registryStore->loadRegistry()->findBySiteId($siteId);
        $plainSecret = is_string($data['siteSecret'] ?? null) ? $data['siteSecret'] : '';
        $secretHash = $plainSecret !== ''
            ? SiteConfig::hashSecret($plainSecret)
            : ($existing !== null ? $existing->secretHash : '');

        if ($secretHash === '') {
            return new HttpResponse(400, ['v' => Protocol::VERSION, 'error' => 'site_secret_required'], $headers);
        }

        $monitorMode = ($data['monitorMode'] ?? true) === true;
        $optInCollective = ($data['optInCollective'] ?? false) === true;
        $usePublicTokens = ($data['usePublicTokens'] ?? false) === true;
        $difficulty = is_int($data['defaultPowDifficulty'] ?? null)
            ? clamp($data['defaultPowDifficulty'], 8, 18)
            : 10;

        $policies = [];
        $failOpenMap = $data['failOpenByAction'] ?? null;
        if (is_array($failOpenMap)) {
            foreach ($failOpenMap as $act => $fo) {
                if (is_string($act) && $act !== '' && is_bool($fo)) {
                    $policies[$act] = new ActionPolicy(
                        action: $act,
                        monitorMode: $monitorMode,
                        failOpen: $fo,
                    );
                }
            }
        }

        $site = new SiteConfig(
            siteId: $siteId,
            allowedOrigins: $allowedOrigins,
            secretHash: $secretHash,
            monitorMode: $monitorMode,
            optInCollective: $optInCollective,
            defaultPowProfile: PowVerifier::PROFILE_BLAKE2B_K16,
            defaultPowDifficulty: $difficulty,
            actionPolicies: $policies,
            usePublicTokens: $usePublicTokens,
        );
        $this->registryStore->upsert($site);

        return new HttpResponse(
            statusCode: 200,
            body: [
                'v' => Protocol::VERSION,
                'saved' => true,
                'siteId' => $site->siteId,
                'allowedOrigins' => $site->allowedOrigins,
                'monitorMode' => $site->monitorMode,
                'optInCollective' => $site->optInCollective,
                'usePublicTokens' => $site->usePublicTokens,
            ],
            headers: $headers,
        );
    }

    /**
     * @return array<string, mixed>
     */
    public function __debugInfo(): array
    {
        return [
            'enabled' => $this->enabled,
            'adminKey' => '[REDACTED]',
        ];
    }
}
