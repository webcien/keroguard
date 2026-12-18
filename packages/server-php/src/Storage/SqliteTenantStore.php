<?php

declare(strict_types=1);

namespace KeroGuard\Storage;

use InvalidArgumentException;
use PDO;
use PDOException;
use RuntimeException;

/**
 * Per-tenant SQLite anti-replay store (`sqlite/kg_<site_id>.sqlite`).
 *
 * Features:
 * - Strict tenant isolation (1 SQLite file per tenant prevents noisy-neighbor write locks).
 * - WAL mode (`synchronous = NORMAL`, `busy_timeout = 5000`) with automatic fallback to DELETE on NFS.
 * - Single atomic `INSERT` by PRIMARY KEY (zero TOCTOU).
 * - Probabilistic garbage collection (~1% of calls, no cron job required).
 */
final class SqliteTenantStore implements SecurityStoreInterface
{
    private const string SITE_ID_PATTERN = '/^[a-z0-9][a-z0-9_-]{2,47}$/';

    /** @var array<string, PDO> */
    private array $connections = [];

    private string $activeMode = 'sqlite-wal';

    public function __construct(
        private readonly string $storageDir,
        private readonly bool $forceDeleteMode = false,
        private readonly int $gcProbabilityPercent = 1,
    ) {
        if (!extension_loaded('pdo_sqlite')) {
            throw new RuntimeException('ext-pdo_sqlite is not available.');
        }
        if (!is_dir($this->storageDir) && !@mkdir($this->storageDir, 0700, true) && !is_dir($this->storageDir)) {
            throw new RuntimeException('Unable to initialize SQLite storage directory.');
        }
    }

    public function consumeChallenge(string $siteId, string $cid, int $exp, ?int $now = null): bool
    {
        return $this->consumeAtomic($siteId, 'spent_challenges', 'cid', $cid, $exp, $now ?? time());
    }

    public function consumeToken(string $siteId, string $jti, int $exp, ?int $now = null): bool
    {
        return $this->consumeAtomic($siteId, 'spent_tokens', 'jti', $jti, $exp, $now ?? time());
    }

    public function storageMode(): string
    {
        return $this->activeMode;
    }

    /**
     * @param 'spent_challenges'|'spent_tokens' $table
     * @param 'cid'|'jti' $idCol
     */
    private function consumeAtomic(
        string $siteId,
        string $table,
        string $idCol,
        string $id,
        int $exp,
        int $now,
    ): bool {
        if ($id === '') {
            return false;
        }

        $pdo = $this->connectionFor($siteId);

        try {
            $stmt = $pdo->prepare(sprintf(
                'INSERT INTO %s (site_id, %s, exp) VALUES (:site_id, :id, :exp)',
                $table,
                $idCol,
            ));
            $stmt->execute([
                ':site_id' => $siteId,
                ':id' => $id,
                ':exp' => $exp,
            ]);
        } catch (PDOException $e) {
            if ($this->isUniqueViolation($e)) {
                return false;
            }
            throw new RuntimeException('SQLite anti-replay write failed.', 0, $e);
        }

        if ($this->gcProbabilityPercent > 0 && random_int(1, 100) <= $this->gcProbabilityPercent) {
            $this->collectGarbage($pdo, $table, $now);
        }

        return true;
    }

    private function connectionFor(string $siteId): PDO
    {
        if (preg_match(self::SITE_ID_PATTERN, $siteId) !== 1) {
            throw new InvalidArgumentException('Invalid siteId format.');
        }

        if (isset($this->connections[$siteId])) {
            return $this->connections[$siteId];
        }

        $dbPath = rtrim($this->storageDir, '/\\') . DIRECTORY_SEPARATOR . 'kg_' . $siteId . '.sqlite';
        $pdo = new PDO('sqlite:' . $dbPath, null, null, [
            PDO::ATTR_ERRMODE => PDO::ERRMODE_EXCEPTION,
            PDO::ATTR_TIMEOUT => 5,
        ]);

        $pdo->exec('PRAGMA busy_timeout = 5000;');
        $pdo->exec('PRAGMA synchronous = NORMAL;');

        if ($this->forceDeleteMode) {
            $pdo->exec('PRAGMA journal_mode = DELETE;');
            $this->activeMode = 'sqlite-delete';
        } else {
            $mode = $this->tryEnableWal($pdo);
            if ($mode !== 'wal') {
                $pdo->exec('PRAGMA journal_mode = DELETE;');
                $this->activeMode = 'sqlite-delete';
            }
        }

        $pdo->exec(
            'CREATE TABLE IF NOT EXISTS spent_challenges (
                site_id TEXT NOT NULL,
                cid     TEXT NOT NULL,
                exp     INTEGER NOT NULL,
                PRIMARY KEY (site_id, cid)
            ) WITHOUT ROWID;',
        );
        $pdo->exec('CREATE INDEX IF NOT EXISTS idx_spent_challenges_exp ON spent_challenges (exp);');

        $pdo->exec(
            'CREATE TABLE IF NOT EXISTS spent_tokens (
                site_id TEXT NOT NULL,
                jti     TEXT NOT NULL,
                exp     INTEGER NOT NULL,
                PRIMARY KEY (site_id, jti)
            ) WITHOUT ROWID;',
        );
        $pdo->exec('CREATE INDEX IF NOT EXISTS idx_spent_tokens_exp ON spent_tokens (exp);');

        $this->connections[$siteId] = $pdo;
        return $pdo;
    }

    private function tryEnableWal(PDO $pdo): string
    {
        try {
            $stmt = $pdo->query('PRAGMA journal_mode = WAL;');
            if ($stmt === false) {
                return 'delete';
            }
            $result = $stmt->fetchColumn();
            return is_string($result) ? strtolower($result) : 'delete';
        } catch (PDOException) {
            return 'delete';
        }
    }

    private function isUniqueViolation(PDOException $e): bool
    {
        $sqlState = (string) $e->getCode();
        if ($sqlState === '23000') {
            return true;
        }
        $msg = $e->getMessage();
        return str_contains($msg, 'UNIQUE constraint failed') || str_contains($msg, 'PRIMARY KEY constraint failed');
    }

    /**
     * @param 'spent_challenges'|'spent_tokens' $table
     */
    private function collectGarbage(PDO $pdo, string $table, int $now): void
    {
        try {
            $stmt = $pdo->prepare(sprintf('DELETE FROM %s WHERE exp < :now', $table));
            $stmt->execute([':now' => $now]);
        } catch (PDOException) {
            // Non-critical background GC error; never fail the already-committed consumption
        }
    }
}
