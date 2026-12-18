<?php

declare(strict_types=1);

namespace KeroGuard\Storage;

use PDO;
use PDOException;
use RuntimeException;
use KeroGuard\Engine\Subgroup;
use KeroGuard\Engine\VerificationResult;

/**
 * Privacy-preserving 30-day anonymous Shadow Mode aggregator (`shadow_stats.sqlite`).
 *
 * Stores ONLY daily aggregate counters segmented by subgroup, traffic class, verdict,
 * and reason code. NEVER stores raw traces, IP addresses, or user identifiers.
 */
final class ShadowStatsStore
{
    private const int RETENTION_DAYS = 30;

    private ?PDO $pdo = null;

    public function __construct(
        private readonly string $storageDir,
    ) {
        if (!extension_loaded('pdo_sqlite')) {
            throw new RuntimeException('ext-pdo_sqlite is required for ShadowStatsStore.');
        }
        if (!is_dir($this->storageDir) && !@mkdir($this->storageDir, 0700, true) && !is_dir($this->storageDir)) {
            throw new RuntimeException('Unable to initialize ShadowStatsStore directory.');
        }
    }

    public function record(string $siteId, Subgroup $subgroup, VerificationResult $result, ?int $now = null): void
    {
        $ts = $now ?? time();
        $utcDay = gmdate('Y-m-d', $ts);
        $pdo = $this->connect();

        $wouldBlock = $result->riskScore >= 0.80 ? 1 : 0;

        $stmt = $pdo->prepare(
            'INSERT INTO shadow_daily (site_id, utc_day, subgroup, traffic_class, verdict, monitor_mode, total_count, would_block_count)
             VALUES (:site_id, :utc_day, :subgroup, :traffic_class, :verdict, :monitor_mode, 1, :would_block)
             ON CONFLICT(site_id, utc_day, subgroup, traffic_class, verdict, monitor_mode)
             DO UPDATE SET total_count = total_count + 1, would_block_count = would_block_count + excluded.would_block_count',
        );
        $stmt->execute([
            ':site_id' => $siteId,
            ':utc_day' => $utcDay,
            ':subgroup' => $subgroup->value,
            ':traffic_class' => $result->classification->value,
            ':verdict' => $result->verdict->value,
            ':monitor_mode' => $result->monitorMode ? 1 : 0,
            ':would_block' => $wouldBlock,
        ]);

        if ($result->reasons !== []) {
            $rStmt = $pdo->prepare(
                'INSERT INTO shadow_reasons (site_id, utc_day, subgroup, reason_code, hits)
                 VALUES (:site_id, :utc_day, :subgroup, :reason_code, 1)
                 ON CONFLICT(site_id, utc_day, subgroup, reason_code)
                 DO UPDATE SET hits = hits + 1',
            );
            foreach ($result->reasons as $code) {
                $rStmt->execute([
                    ':site_id' => $siteId,
                    ':utc_day' => $utcDay,
                    ':subgroup' => $subgroup->value,
                    ':reason_code' => $code,
                ]);
            }
        }

        // Probabilistic 30-day retention purge
        if (random_int(1, 50) === 1) {
            $this->purgeExpired($ts);
        }
    }

    public function recordRecovery(string $siteId, Subgroup $subgroup, ?int $now = null): void
    {
        $ts = $now ?? time();
        $utcDay = gmdate('Y-m-d', $ts);
        $pdo = $this->connect();
        $stmt = $pdo->prepare(
            'INSERT INTO shadow_reasons (site_id, utc_day, subgroup, reason_code, hits)
             VALUES (:site_id, :utc_day, :subgroup, :reason_code, 1)
             ON CONFLICT(site_id, utc_day, subgroup, reason_code)
             DO UPDATE SET hits = hits + 1',
        );
        $stmt->execute([
            ':site_id' => $siteId,
            ':utc_day' => $utcDay,
            ':subgroup' => $subgroup->value,
            ':reason_code' => 'false_positive_recovery_triggered',
        ]);
    }

    public function purgeExpired(?int $now = null): void
    {
        $cutoff = gmdate('Y-m-d', ($now ?? time()) - (self::RETENTION_DAYS * 86_400));
        $pdo = $this->connect();
        $pdo->prepare('DELETE FROM shadow_daily WHERE utc_day < :cutoff')->execute([':cutoff' => $cutoff]);
        $pdo->prepare('DELETE FROM shadow_reasons WHERE utc_day < :cutoff')->execute([':cutoff' => $cutoff]);
    }

    /**
     * @return array{subgroups: array<string, array{total: int, wouldBlock: int}>, reasons: array<string, int>}
     */
    public function summaryForSite(string $siteId): array
    {
        $pdo = $this->connect();

        $sStmt = $pdo->prepare(
            'SELECT subgroup, SUM(total_count) AS total, SUM(would_block_count) AS would_block
             FROM shadow_daily WHERE site_id = :site_id GROUP BY subgroup',
        );
        $sStmt->execute([':site_id' => $siteId]);

        $subgroups = [];
        foreach ($sStmt->fetchAll(PDO::FETCH_ASSOC) as $row) {
            if (!is_array($row)) {
                continue;
            }
            $sg = is_string($row['subgroup'] ?? null) ? $row['subgroup'] : 'unknown';
            $subgroups[$sg] = [
                'total' => is_numeric($row['total'] ?? null) ? (int) $row['total'] : 0,
                'wouldBlock' => is_numeric($row['would_block'] ?? null) ? (int) $row['would_block'] : 0,
            ];
        }

        $rStmt = $pdo->prepare(
            'SELECT reason_code, SUM(hits) AS hits
             FROM shadow_reasons WHERE site_id = :site_id GROUP BY reason_code ORDER BY hits DESC',
        );
        $rStmt->execute([':site_id' => $siteId]);

        $reasons = [];
        foreach ($rStmt->fetchAll(PDO::FETCH_ASSOC) as $row) {
            if (!is_array($row)) {
                continue;
            }
            $code = is_string($row['reason_code'] ?? null) ? $row['reason_code'] : '';
            if ($code !== '') {
                $reasons[$code] = is_numeric($row['hits'] ?? null) ? (int) $row['hits'] : 0;
            }
        }

        return ['subgroups' => $subgroups, 'reasons' => $reasons];
    }

    private function connect(): PDO
    {
        if ($this->pdo !== null) {
            return $this->pdo;
        }

        $path = rtrim($this->storageDir, '/\\') . DIRECTORY_SEPARATOR . 'shadow_stats.sqlite';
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
            'CREATE TABLE IF NOT EXISTS shadow_daily (
                site_id TEXT NOT NULL,
                utc_day TEXT NOT NULL,
                subgroup TEXT NOT NULL,
                traffic_class TEXT NOT NULL,
                verdict TEXT NOT NULL,
                monitor_mode INTEGER NOT NULL,
                total_count INTEGER NOT NULL DEFAULT 0,
                would_block_count INTEGER NOT NULL DEFAULT 0,
                PRIMARY KEY (site_id, utc_day, subgroup, traffic_class, verdict, monitor_mode)
            ) WITHOUT ROWID;',
        );
        $pdo->exec(
            'CREATE TABLE IF NOT EXISTS shadow_reasons (
                site_id TEXT NOT NULL,
                utc_day TEXT NOT NULL,
                subgroup TEXT NOT NULL,
                reason_code TEXT NOT NULL,
                hits INTEGER NOT NULL DEFAULT 0,
                PRIMARY KEY (site_id, utc_day, subgroup, reason_code)
            ) WITHOUT ROWID;',
        );

        $this->pdo = $pdo;
        return $pdo;
    }
}
