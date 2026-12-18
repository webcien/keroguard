<?php

declare(strict_types=1);

namespace KeroGuard\Storage;

use InvalidArgumentException;
use PDO;
use PDOException;
use RuntimeException;
use KeroGuard\Crypto\Base64Url;
use KeroGuard\Crypto\KeyRing;

/**
 * Multi-granular CGNAT-safe rate-limiting cache (IPv4 /32+/24, IPv6 /64+/56+/48).
 *
 * Security & privacy invariants (AGENTS.md Invariants 5, 8 & 9):
 * - Subnet prefixes are **pseudonymized** (`BLAKE2b(scope || prefix || daily_salt)`), NEVER stored raw.
 * - NEVER hard-blocks by `/24` or CGNAT subnet; ONLY returns an adaptive PoW difficulty boost via `clamp()`.
 * - Cross-domain collective pressure is strictly **`opt-in` per tenant** (`$optInCollective === true`).
 * - APCu is allowed ONLY here as optional fast counter cache (NEVER for anti-replay); falls back to per-tenant SQLite.
 */
final class RateLimitCache
{
    private const string SITE_ID_PATTERN = '/^[a-z0-9][a-z0-9_-]{2,47}$/';
    private const int WINDOW_SECONDS = 60;

    /** @var array<string, PDO> */
    private array $connections = [];

    public function __construct(
        private readonly string $storageDir,
        private readonly KeyRing $keyRing,
        private readonly bool $allowApcu = true,
    ) {
        if (!is_dir($this->storageDir) && !@mkdir($this->storageDir, 0700, true) && !is_dir($this->storageDir)) {
            throw new RuntimeException('Unable to initialize RateLimitCache directory.');
        }
    }

    /**
     * Records one challenge hit across CGNAT-safe granularities and returns a bounded
     * PoW difficulty boost (`0..6`). Never blocks hard.
     */
    public function recordAndDifficultyBoost(
        string $siteId,
        string $clientIp,
        bool $optInCollective = false,
        ?int $now = null,
    ): int {
        if (preg_match(self::SITE_ID_PATTERN, $siteId) !== 1) {
            throw new InvalidArgumentException('Invalid siteId format.');
        }

        $prefixes = self::extractPrefixes($clientIp);
        if ($prefixes === []) {
            return 0;
        }

        $ts = $now ?? time();
        $windowStart = intdiv($ts, self::WINDOW_SECONDS) * self::WINDOW_SECONDS;
        $exp = $windowStart + (self::WINDOW_SECONDS * 2);
        $dailySalt = $this->keyRing->deriveDailyRateSalt(gmdate('Y-m-d', $ts));

        $boost = 0;

        foreach ($prefixes as $granularity => $maskedBytes) {
            $bucket = Base64Url::encode(
                sodium_crypto_generichash($siteId . '|' . $granularity . '|' . $maskedBytes, $dailySalt, 16),
            );
            $hits = $this->incrementBucket($siteId, $bucket, $windowStart, $exp, $ts);
            $boost = max($boost, $this->boostForGranularity($granularity, $hits));

            // Strictly opt-in collective defense across participating tenants (GDPR controller separation)
            if ($optInCollective && ($granularity === 'v4_24' || $granularity === 'v6_48')) {
                $collectiveBucket = Base64Url::encode(
                    sodium_crypto_generichash('collective|' . $granularity . '|' . $maskedBytes, $dailySalt, 16),
                );
                $cHits = $this->incrementBucket('_collective', $collectiveBucket, $windowStart, $exp, $ts);
                if ($cHits >= 120) {
                    $boost = max($boost, 2);
                } elseif ($cHits >= 60) {
                    $boost = max($boost, 1);
                }
            }
        }

        return clamp($boost, 0, 6);
    }

    /**
     * Extracts binary masked network prefixes:
     * - IPv4: `v4_32` (/32) and `v4_24` (/24)
     * - IPv6: `v6_64` (/64), `v6_56` (/56), `v6_48` (/48)
     *
     * @return array<string, string>
     */
    public static function extractPrefixes(string $ip): array
    {
        $bin = @inet_pton(trim($ip));
        if ($bin === false) {
            return [];
        }

        if (strlen($bin) === 4) {
            return [
                'v4_32' => $bin,
                'v4_24' => substr($bin, 0, 3) . "\x00",
            ];
        }

        if (strlen($bin) === 16) {
            return [
                'v6_64' => substr($bin, 0, 8) . str_repeat("\x00", 8),
                'v6_56' => substr($bin, 0, 7) . str_repeat("\x00", 9),
                'v6_48' => substr($bin, 0, 6) . str_repeat("\x00", 10),
            ];
        }

        return [];
    }

    private function boostForGranularity(string $granularity, int $hits): int
    {
        // Tighter thresholds on /32 and /64; generous thresholds on CGNAT /24, /56, /48 (never hard-block)
        return match ($granularity) {
            'v4_32', 'v6_64' => match (true) {
                $hits >= 60 => 4,
                $hits >= 30 => 3,
                $hits >= 15 => 2,
                $hits >= 8 => 1,
                default => 0,
            },
            'v4_24', 'v6_56' => match (true) {
                $hits >= 240 => 3,
                $hits >= 120 => 2,
                $hits >= 50 => 1,
                default => 0,
            },
            default => match (true) {
                $hits >= 400 => 2,
                $hits >= 180 => 1,
                default => 0,
            },
        };
    }

    private function incrementBucket(string $scope, string $bucketKey, int $windowStart, int $exp, int $now): int
    {
        if ($this->allowApcu && function_exists('apcu_enabled') && apcu_enabled()) {
            $apcuKey = 'kg_rl:' . $scope . ':' . $windowStart . ':' . $bucketKey;
            if (function_exists('apcu_inc') && function_exists('apcu_add')) {
                apcu_add($apcuKey, 0, self::WINDOW_SECONDS * 2);
                $val = apcu_inc($apcuKey, 1);
                if (is_int($val)) {
                    return $val;
                }
            }
        }

        if (!extension_loaded('pdo_sqlite')) {
            return 1;
        }

        $pdo = $this->sqliteFor($scope);
        $stmt = $pdo->prepare(
            'INSERT INTO rate_counters (bucket_key, window_start, hits, exp)
             VALUES (:k, :w, 1, :e)
             ON CONFLICT(bucket_key, window_start) DO UPDATE SET hits = hits + 1
             RETURNING hits',
        );
        $stmt->execute([':k' => $bucketKey, ':w' => $windowStart, ':e' => $exp]);
        $hits = $stmt->fetchColumn();

        if (random_int(1, 100) === 1) {
            try {
                $pdo->prepare('DELETE FROM rate_counters WHERE exp < :now')->execute([':now' => $now]);
            } catch (PDOException) {
                // Non-critical GC
            }
        }

        return is_numeric($hits) ? (int) $hits : 1;
    }

    private function sqliteFor(string $scope): PDO
    {
        if (isset($this->connections[$scope])) {
            return $this->connections[$scope];
        }

        $file = $scope === '_collective'
            ? 'collective_rate.sqlite'
            : 'kg_' . $scope . '.sqlite';
        $path = rtrim($this->storageDir, '/\\') . DIRECTORY_SEPARATOR . $file;

        $pdo = new PDO('sqlite:' . $path, null, null, [
            PDO::ATTR_ERRMODE => PDO::ERRMODE_EXCEPTION,
            PDO::ATTR_TIMEOUT => 5,
        ]);
        $pdo->exec('PRAGMA busy_timeout = 5000;');
        $pdo->exec('PRAGMA synchronous = NORMAL;');
        try {
            $pdo->exec('PRAGMA journal_mode = WAL;');
        } catch (PDOException) {
            $pdo->exec('PRAGMA journal_mode = DELETE;');
        }

        $pdo->exec(
            'CREATE TABLE IF NOT EXISTS rate_counters (
                bucket_key   TEXT NOT NULL,
                window_start INTEGER NOT NULL,
                hits         INTEGER NOT NULL DEFAULT 1,
                exp          INTEGER NOT NULL,
                PRIMARY KEY (bucket_key, window_start)
            ) WITHOUT ROWID;',
        );
        $pdo->exec('CREATE INDEX IF NOT EXISTS idx_rate_counters_exp ON rate_counters (exp);');

        $this->connections[$scope] = $pdo;
        return $pdo;
    }
}
