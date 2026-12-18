<?php

declare(strict_types=1);

namespace KeroGuard\Storage;

use RuntimeException;

/**
 * Resilient security-state cascade:
 * 1) SQLite WAL per tenant -> 2) SQLite DELETE -> 3) AtomicFileStore (flock) -> fail-closed.
 *
 * APCu is NEVER part of this cascade.
 */
final class ResilientSecurityStore implements SecurityStoreInterface
{
    private SecurityStoreInterface $activeStore;

    public function __construct(string $storageDir)
    {
        if (extension_loaded('pdo_sqlite')) {
            try {
                $this->activeStore = new SqliteTenantStore($storageDir);
                return;
            } catch (RuntimeException) {
                // Fall through to AtomicFileStore
            }
        }

        $this->activeStore = new AtomicFileStore($storageDir);
    }

    public function consumeChallenge(string $siteId, string $cid, int $exp, ?int $now = null): bool
    {
        return $this->activeStore->consumeChallenge($siteId, $cid, $exp, $now);
    }

    public function consumeToken(string $siteId, string $jti, int $exp, ?int $now = null): bool
    {
        return $this->activeStore->consumeToken($siteId, $jti, $exp, $now);
    }

    public function storageMode(): string
    {
        return $this->activeStore->storageMode();
    }
}
