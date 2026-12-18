<?php

declare(strict_types=1);

namespace KeroGuard\Storage;

/**
 * Security anti-replay store contract.
 *
 * Per AGENTS.md Invariant 5:
 * - Implementations MUST perform atomic single-step consumption (no SELECT-then-INSERT TOCTOU).
 * - APCu MUST NEVER implement this interface.
 */
interface SecurityStoreInterface
{
    /**
     * Atomically marks a challenge `cid` as spent for `siteId`.
     * Returns true if newly consumed, false if already spent (replay).
     */
    public function consumeChallenge(string $siteId, string $cid, int $exp, ?int $now = null): bool;

    /**
     * Atomically marks a token `jti` as spent for `siteId`.
     * Returns true if newly consumed, false if already spent (replay).
     */
    public function consumeToken(string $siteId, string $jti, int $exp, ?int $now = null): bool;

    public function storageMode(): string;
}
