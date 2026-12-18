<?php

declare(strict_types=1);

namespace KeroGuard\Tests;

use PHPUnit\Framework\TestCase;
use KeroGuard\Storage\AtomicFileStore;
use KeroGuard\Storage\SqliteTenantStore;

final class StorageAntiReplayTest extends TestCase
{
    private string $tmpDir;

    protected function setUp(): void
    {
        $this->tmpDir = sys_get_temp_dir() . DIRECTORY_SEPARATOR . 'kg_test_' . bin2hex(random_bytes(6));
        mkdir($this->tmpDir, 0700, true);
    }

    protected function tearDown(): void
    {
        $this->removeDir($this->tmpDir);
    }

    public function testSqliteWalIsolatesTenantsAndPreventsReplay(): void
    {
        $store = new SqliteTenantStore($this->tmpDir);
        $now = 1_800_000_000;

        self::assertTrue($store->consumeChallenge('kg_site_a', 'cid_001', $now + 120, $now));
        self::assertFalse($store->consumeChallenge('kg_site_a', 'cid_001', $now + 120, $now));

        // Distinct tenant gets its own isolated SQLite file
        self::assertTrue($store->consumeChallenge('kg_site_b', 'cid_001', $now + 120, $now));
        self::assertFileExists($this->tmpDir . DIRECTORY_SEPARATOR . 'kg_kg_site_a.sqlite');
        self::assertFileExists($this->tmpDir . DIRECTORY_SEPARATOR . 'kg_kg_site_b.sqlite');
        self::assertSame('sqlite-wal', $store->storageMode());

        // Tokens also consume atomically once
        self::assertTrue($store->consumeToken('kg_site_a', 'jti_001', $now + 120, $now));
        self::assertFalse($store->consumeToken('kg_site_a', 'jti_001', $now + 120, $now));
    }

    public function testSqliteDeleteFallbackModeWorks(): void
    {
        $store = new SqliteTenantStore($this->tmpDir, forceDeleteMode: true);
        $now = 1_800_000_000;

        self::assertTrue($store->consumeChallenge('kg_site_del', 'cid_del_1', $now + 120, $now));
        self::assertFalse($store->consumeChallenge('kg_site_del', 'cid_del_1', $now + 120, $now));
        self::assertSame('sqlite-delete', $store->storageMode());
    }

    public function testAtomicFileStorePreventsReplayWithFlock(): void
    {
        $store = new AtomicFileStore($this->tmpDir);
        $now = 1_800_000_000;

        self::assertTrue($store->consumeChallenge('kg_site_f', 'cid_f1', $now + 120, $now));
        self::assertFalse($store->consumeChallenge('kg_site_f', 'cid_f1', $now + 120, $now));
        self::assertTrue($store->consumeToken('kg_site_f', 'jti_f1', $now + 120, $now));
        self::assertFalse($store->consumeToken('kg_site_f', 'jti_f1', $now + 120, $now));
        self::assertSame('atomic-file', $store->storageMode());
    }

    public function testConcurrentMultiProcessReplayOnSqliteWalProducesZeroReplays(): void
    {
        // Pre-initialize schema so all child processes race directly on INSERT
        $store = new SqliteTenantStore($this->tmpDir);
        $now = 1_800_000_000;
        self::assertTrue($store->consumeChallenge('kg_race', 'cid_warmup', $now + 120, $now));

        $autoload = dirname(__DIR__) . DIRECTORY_SEPARATOR . 'vendor' . DIRECTORY_SEPARATOR . 'autoload.php';
        $workerScript = sprintf(
            'require %s; $s = new KeroGuard\Storage\SqliteTenantStore(%s, false, 0); exit($s->consumeChallenge("kg_race", "cid_contested", %d, %d) ? 10 : 20);',
            var_export($autoload, true),
            var_export($this->tmpDir, true),
            $now + 120,
            $now,
        );

        $procs = [];
        $workers = 12;
        for ($i = 0; $i < $workers; $i++) {
            $cmd = [PHP_BINARY, '-r', $workerScript];
            $proc = proc_open($cmd, [0 => ['pipe', 'r'], 1 => ['pipe', 'w'], 2 => ['pipe', 'w']], $pipes);
            self::assertIsResource($proc);
            fclose($pipes[0]);
            $procs[] = [$proc, $pipes[1], $pipes[2]];
        }

        $winners = 0;
        $replays = 0;
        foreach ($procs as [$proc, $out, $err]) {
            stream_get_contents($out);
            $stderr = stream_get_contents($err);
            fclose($out);
            fclose($err);
            $code = proc_close($proc);
            if ($code === 10) {
                $winners++;
            } elseif ($code === 20) {
                $replays++;
            } else {
                self::fail('Unexpected worker exit code ' . $code . ': ' . (string) $stderr);
            }
        }

        // Exactly ONE winner and (workers - 1) rejected replays = 0 replays!
        self::assertSame(1, $winners);
        self::assertSame($workers - 1, $replays);
    }

    private function removeDir(string $dir): void
    {
        if (!is_dir($dir)) {
            return;
        }
        $items = scandir($dir);
        if ($items === false) {
            return;
        }
        foreach ($items as $item) {
            if ($item === '.' || $item === '..') {
                continue;
            }
            $full = $dir . DIRECTORY_SEPARATOR . $item;
            if (is_dir($full)) {
                $this->removeDir($full);
            } else {
                @unlink($full);
            }
        }
        @rmdir($dir);
    }
}
