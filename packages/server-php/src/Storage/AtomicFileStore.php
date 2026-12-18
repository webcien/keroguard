<?php

declare(strict_types=1);

namespace KeroGuard\Storage;

use InvalidArgumentException;
use JsonException;
use RuntimeException;

/**
 * Universal fallback anti-replay store using `flock(LOCK_EX)` and strict PHP 8.6 stream checks.
 *
 * Per AGENTS.md Invariant 5 & `.agents/rules/php-core-86.md`:
 * - Always checks boolean returns of `file_put_contents()` and `fclose()`.
 * - Fails closed (throws RuntimeException) if persistence fails.
 * - Sharded by tenant + hash prefix to keep file sizes tiny and lock contention minimal.
 */
final readonly class AtomicFileStore implements SecurityStoreInterface
{
    private const string SITE_ID_PATTERN = '/^[a-z0-9][a-z0-9_-]{2,47}$/';

    public function __construct(
        private string $storageDir,
    ) {
        if (!is_dir($this->storageDir) && !@mkdir($this->storageDir, 0700, true) && !is_dir($this->storageDir)) {
            throw new RuntimeException('Unable to initialize AtomicFileStore directory.');
        }
    }

    public function consumeChallenge(string $siteId, string $cid, int $exp, ?int $now = null): bool
    {
        return $this->consume('ch', $siteId, $cid, $exp, $now ?? time());
    }

    public function consumeToken(string $siteId, string $jti, int $exp, ?int $now = null): bool
    {
        return $this->consume('tk', $siteId, $jti, $exp, $now ?? time());
    }

    public function storageMode(): string
    {
        return 'atomic-file';
    }

    private function consume(string $kind, string $siteId, string $id, int $exp, int $now): bool
    {
        if (preg_match(self::SITE_ID_PATTERN, $siteId) !== 1) {
            throw new InvalidArgumentException('Invalid siteId format.');
        }
        if ($id === '') {
            return false;
        }

        $tenantDir = rtrim($this->storageDir, '/\\') . DIRECTORY_SEPARATOR . 'kg_flock_' . $siteId;
        if (!is_dir($tenantDir) && !@mkdir($tenantDir, 0700, true) && !is_dir($tenantDir)) {
            throw new RuntimeException('Unable to create tenant flock directory.');
        }

        $shard = substr(hash('sha256', $id), 0, 2);
        $lockPath = $tenantDir . DIRECTORY_SEPARATOR . $kind . '_' . $shard . '.lock';
        $dataPath = $tenantDir . DIRECTORY_SEPARATOR . $kind . '_' . $shard . '.json';

        $lockHandle = @fopen($lockPath, 'c+');
        if ($lockHandle === false) {
            throw new RuntimeException('Unable to open lock file for anti-replay.');
        }

        if (!flock($lockHandle, LOCK_EX)) {
            fclose($lockHandle);
            throw new RuntimeException('Unable to acquire exclusive flock for anti-replay.');
        }

        try {
            $records = $this->readRecords($dataPath, $now);

            if (isset($records[$id])) {
                return false;
            }

            $records[$id] = $exp;

            try {
                $encoded = json_encode($records, JSON_THROW_ON_ERROR);
            } catch (JsonException $e) {
                throw new RuntimeException('Failed to encode anti-replay records.', 0, $e);
            }

            $written = file_put_contents($dataPath, $encoded);
            if ($written === false) {
                throw new RuntimeException('AtomicFileStore failed to write anti-replay file.');
            }

            return true;
        } finally {
            $unlocked = flock($lockHandle, LOCK_UN);
            $closed = fclose($lockHandle);
            if (!$unlocked || !$closed) {
                throw new RuntimeException('AtomicFileStore failed to cleanly unlock or close lock file.');
            }
        }
    }

    /**
     * @return array<string, int>
     */
    private function readRecords(string $dataPath, int $now): array
    {
        if (!is_file($dataPath)) {
            return [];
        }

        $raw = file_get_contents($dataPath);
        if ($raw === false || $raw === '') {
            return [];
        }

        try {
            $decoded = json_decode($raw, true, 8, JSON_THROW_ON_ERROR);
        } catch (JsonException) {
            return [];
        }

        if (!is_array($decoded)) {
            return [];
        }

        $active = [];
        foreach ($decoded as $key => $expiry) {
            if (is_string($key) && is_int($expiry) && $expiry >= $now) {
                $active[$key] = $expiry;
            }
        }
        return $active;
    }
}
