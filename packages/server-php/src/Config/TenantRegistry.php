<?php

declare(strict_types=1);

namespace KeroGuard\Config;

use SensitiveParameter;

/**
 * Multi-tenant registry mapping `siteId` and `site_secret` to isolated `SiteConfig` records.
 */
final class TenantRegistry
{
    /** @var array<string, SiteConfig> */
    private array $sites = [];

    /**
     * @param list<SiteConfig> $sites
     */
    public function __construct(array $sites = [])
    {
        foreach ($sites as $site) {
            $this->register($site);
        }
    }

    public function register(SiteConfig $site): void
    {
        $this->sites[$site->siteId] = $site;
    }

    public function findBySiteId(string $siteId): ?SiteConfig
    {
        return $this->sites[$siteId] ?? null;
    }

    public function authenticateSecret(#[SensitiveParameter] string $plainSecret): ?SiteConfig
    {
        if ($plainSecret === '') {
            return null;
        }
        foreach ($this->sites as $site) {
            if ($site->verifySecret($plainSecret)) {
                return $site;
            }
        }
        return null;
    }

    public function count(): int
    {
        return count($this->sites);
    }
}
