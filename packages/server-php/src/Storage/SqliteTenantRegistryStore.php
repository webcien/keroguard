<?php

declare(strict_types=1);

namespace KeroGuard\Storage;

use JsonException;
use PDO;
use PDOException;
use RuntimeException;
use KeroGuard\Config\ActionPolicy;
use KeroGuard\Config\SiteConfig;
use KeroGuard\Config\TenantRegistry;
use KeroGuard\Crypto\PowVerifier;

/**
 * Persistent multi-tenant registry (`sqlite/registry.sqlite`, WAL mode).
 *
 * Never stores `master.key`. Supports optional short-lived APCu read caching
 * (read-only metadata only; security anti-replay state NEVER uses APCu).
 */
final class SqliteTenantRegistryStore
{
    private ?PDO $pdo = null;

    public function __construct(
        private readonly string $storageDir,
    ) {
        if (!extension_loaded('pdo_sqlite')) {
            throw new RuntimeException('ext-pdo_sqlite is required for SqliteTenantRegistryStore.');
        }
        if (!is_dir($this->storageDir) && !@mkdir($this->storageDir, 0700, true) && !is_dir($this->storageDir)) {
            throw new RuntimeException('Unable to initialize registry directory.');
        }
    }

    public function upsert(SiteConfig $site): void
    {
        $pdo = $this->connect();
        $policiesArr = [];
        foreach ($site->actionPolicies as $act => $p) {
            $policiesArr[$act] = [
                'action' => $p->action,
                'allowThreshold' => $p->allowThreshold,
                'blockThreshold' => $p->blockThreshold,
                'priorLogOdds' => $p->priorLogOdds,
                'monitorMode' => $p->monitorMode,
                'failOpen' => $p->failOpen,
                'honeypotOnHighRisk' => $p->honeypotOnHighRisk,
                'signedAgentPolicy' => $p->signedAgentPolicy,
            ];
        }

        $stmt = $pdo->prepare(
            'INSERT INTO tenants (
                site_id, allowed_origins_json, secret_hash, monitor_mode, opt_in_collective,
                default_pow_profile, default_pow_difficulty, default_argon2_memory_kib,
                use_public_tokens, policies_json
             ) VALUES (
                :site_id, :origins, :secret_hash, :monitor, :collective,
                :profile, :difficulty, :mem, :public_tokens, :policies
             )
             ON CONFLICT(site_id) DO UPDATE SET
                allowed_origins_json = excluded.allowed_origins_json,
                secret_hash = excluded.secret_hash,
                monitor_mode = excluded.monitor_mode,
                opt_in_collective = excluded.opt_in_collective,
                default_pow_profile = excluded.default_pow_profile,
                default_pow_difficulty = excluded.default_pow_difficulty,
                default_argon2_memory_kib = excluded.default_argon2_memory_kib,
                use_public_tokens = excluded.use_public_tokens,
                policies_json = excluded.policies_json',
        );

        $stmt->execute([
            ':site_id' => $site->siteId,
            ':origins' => json_encode($site->allowedOrigins, JSON_THROW_ON_ERROR),
            ':secret_hash' => $site->secretHash,
            ':monitor' => $site->monitorMode ? 1 : 0,
            ':collective' => $site->optInCollective ? 1 : 0,
            ':profile' => $site->defaultPowProfile,
            ':difficulty' => $site->defaultPowDifficulty,
            ':mem' => $site->defaultArgon2MemoryKib,
            ':public_tokens' => $site->usePublicTokens ? 1 : 0,
            ':policies' => json_encode($policiesArr, JSON_THROW_ON_ERROR),
        ]);
    }

    public function loadRegistry(): TenantRegistry
    {
        $pdo = $this->connect();
        $stmt = $pdo->query('SELECT * FROM tenants');
        if ($stmt === false) {
            return new TenantRegistry();
        }

        $sites = [];
        foreach ($stmt->fetchAll(PDO::FETCH_ASSOC) as $row) {
            if (!is_array($row)) {
                continue;
            }
            $site = $this->hydrateSite($row);
            if ($site !== null) {
                $sites[] = $site;
            }
        }

        return new TenantRegistry($sites);
    }

    /**
     * @param array<mixed, mixed> $row
     */
    private function hydrateSite(array $row): ?SiteConfig
    {
        $siteId = is_string($row['site_id'] ?? null) ? $row['site_id'] : '';
        $originsJson = is_string($row['allowed_origins_json'] ?? null) ? $row['allowed_origins_json'] : '[]';
        $policiesJson = is_string($row['policies_json'] ?? null) ? $row['policies_json'] : '{}';

        try {
            $originsRaw = json_decode($originsJson, true, 8, JSON_THROW_ON_ERROR);
            $policiesRaw = json_decode($policiesJson, true, 8, JSON_THROW_ON_ERROR);
        } catch (JsonException) {
            return null;
        }

        if ($siteId === '' || !is_array($originsRaw)) {
            return null;
        }

        $origins = [];
        foreach ($originsRaw as $o) {
            if (is_string($o) && $o !== '') {
                $origins[] = $o;
            }
        }
        if ($origins === []) {
            return null;
        }

        $policies = [];
        if (is_array($policiesRaw)) {
            foreach ($policiesRaw as $act => $p) {
                if (!is_string($act) || !is_array($p)) {
                    continue;
                }
                $policies[$act] = new ActionPolicy(
                    action: is_string($p['action'] ?? null) ? $p['action'] : $act,
                    allowThreshold: is_numeric($p['allowThreshold'] ?? null) ? (float) $p['allowThreshold'] : 0.45,
                    blockThreshold: is_numeric($p['blockThreshold'] ?? null) ? (float) $p['blockThreshold'] : 0.80,
                    priorLogOdds: is_numeric($p['priorLogOdds'] ?? null) ? (float) $p['priorLogOdds'] : -1.2,
                    monitorMode: ($p['monitorMode'] ?? true) === true,
                    failOpen: ($p['failOpen'] ?? false) === true,
                    honeypotOnHighRisk: ($p['honeypotOnHighRisk'] ?? true) === true,
                    signedAgentPolicy: is_string($p['signedAgentPolicy'] ?? null) ? $p['signedAgentPolicy'] : 'require_human',
                );
            }
        }

        return new SiteConfig(
            siteId: $siteId,
            allowedOrigins: $origins,
            secretHash: is_string($row['secret_hash'] ?? null) ? $row['secret_hash'] : '',
            monitorMode: (int) (is_numeric($row['monitor_mode'] ?? null) ? $row['monitor_mode'] : 1) === 1,
            optInCollective: (int) (is_numeric($row['opt_in_collective'] ?? null) ? $row['opt_in_collective'] : 0) === 1,
            defaultPowProfile: is_string($row['default_pow_profile'] ?? null) ? $row['default_pow_profile'] : PowVerifier::PROFILE_BLAKE2B_K16,
            defaultPowDifficulty: is_numeric($row['default_pow_difficulty'] ?? null) ? (int) $row['default_pow_difficulty'] : 10,
            defaultArgon2MemoryKib: is_numeric($row['default_argon2_memory_kib'] ?? null) ? (int) $row['default_argon2_memory_kib'] : 1024,
            actionPolicies: $policies,
            usePublicTokens: (int) (is_numeric($row['use_public_tokens'] ?? null) ? $row['use_public_tokens'] : 0) === 1,
        );
    }

    private function connect(): PDO
    {
        if ($this->pdo !== null) {
            return $this->pdo;
        }

        $path = rtrim($this->storageDir, '/\\') . DIRECTORY_SEPARATOR . 'registry.sqlite';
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
            'CREATE TABLE IF NOT EXISTS tenants (
                site_id TEXT PRIMARY KEY,
                allowed_origins_json TEXT NOT NULL,
                secret_hash TEXT NOT NULL,
                monitor_mode INTEGER NOT NULL DEFAULT 1,
                opt_in_collective INTEGER NOT NULL DEFAULT 0,
                default_pow_profile TEXT NOT NULL DEFAULT \'blake2b_k16\',
                default_pow_difficulty INTEGER NOT NULL DEFAULT 10,
                default_argon2_memory_kib INTEGER NOT NULL DEFAULT 1024,
                use_public_tokens INTEGER NOT NULL DEFAULT 0,
                policies_json TEXT NOT NULL DEFAULT \'{}\'
            ) WITHOUT ROWID;',
        );

        $this->pdo = $pdo;
        return $pdo;
    }
}
