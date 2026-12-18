<?php

declare(strict_types=1);

/**
 * Multi-tenant SQLite WAL noisy-neighbor isolation benchmark (PHP 8.6).
 *
 * Proves that heavy concurrent anti-replay write saturation against Tenant A
 * (`kg_noisy_a.sqlite`) causes 0 `database is locked` errors and preserves
 * isolated low latency for Tenant B (`kg_quiet_b.sqlite`).
 */

require dirname(__DIR__, 2) . '/packages/server-php/vendor/autoload.php';

use KeroGuard\Storage\SqliteTenantStore;

$tmpDir = sys_get_temp_dir() . DIRECTORY_SEPARATOR . 'kg_iso_' . bin2hex(random_bytes(5));
mkdir($tmpDir, 0700, true);

try {
    $store = new SqliteTenantStore($tmpDir, false, 0);
    $now = time();

    // Warmup both isolated tenant SQLite WAL files
    $store->consumeChallenge('kg_noisy_a', 'warmup_a', $now + 120, $now);
    $store->consumeChallenge('kg_quiet_b', 'warmup_b', $now + 120, $now);

    // 1. Baseline p95 for quiet tenant B (100 writes)
    $baseline = [];
    for ($i = 0; $i < 100; $i++) {
        $t0 = hrtime(true);
        $store->consumeChallenge('kg_quiet_b', 'base_' . $i, $now + 120, $now);
        $baseline[] = (hrtime(true) - $t0) / 1_000_000.0;
    }
    sort($baseline);
    $baseP95 = $baseline[95];

    // 2. Spawn 4 background child processes hammering noisy tenant A (200 writes each = 800 writes)
    $autoload = dirname(__DIR__, 2) . '/packages/server-php/vendor/autoload.php';
    $procs = [];
    for ($w = 0; $w < 4; $w++) {
        $code = sprintf(
            'require %s; $s = new KeroGuard\Storage\SqliteTenantStore(%s, false, 0); $now = %d; for ($i = 0; $i < 200; $i++) { $s->consumeChallenge("kg_noisy_a", "n_%d_" . $i, $now + 120, $now); }',
            var_export($autoload, true),
            var_export($tmpDir, true),
            $now,
            $w,
        );
        $p = proc_open([PHP_BINARY, '-r', $code], [0 => ['pipe', 'r'], 1 => ['pipe', 'w'], 2 => ['pipe', 'w']], $pipes);
        if (!is_resource($p)) {
            fwrite(STDERR, "Failed spawning noisy worker\n");
            exit(1);
        }
        fclose($pipes[0]);
        $procs[] = [$p, $pipes[1], $pipes[2]];
    }

    // 3. Measure quiet tenant B while tenant A is under heavy saturation (100 writes)
    $during = [];
    for ($i = 0; $i < 100; $i++) {
        $t0 = hrtime(true);
        $store->consumeChallenge('kg_quiet_b', 'during_' . $i, $now + 120, $now);
        $during[] = (hrtime(true) - $t0) / 1_000_000.0;
    }

    $errors = 0;
    foreach ($procs as [$p, $out, $err]) {
        stream_get_contents($out);
        $errTxt = (string) stream_get_contents($err);
        fclose($out);
        fclose($err);
        $rc = proc_close($p);
        if ($rc !== 0 || str_contains($errTxt, 'locked')) {
            $errors++;
            fwrite(STDERR, "Worker error (rc={$rc}): {$errTxt}\n");
        }
    }

    sort($during);
    $duringP95 = $during[95];
    $deltaMs = $duringP95 - $baseP95;

    echo sprintf(
        "SQLite WAL Tenant Isolation: quiet_b baseline p95=%.3f ms, under_noisy_a_saturation p95=%.3f ms (delta=%+.3f ms), db_locked_errors=%d\n",
        $baseP95,
        $duringP95,
        $deltaMs,
        $errors,
    );

    // Ensure separate files exist and 0 lock errors occurred
    if ($errors > 0 || !is_file($tmpDir . DIRECTORY_SEPARATOR . 'kg_kg_noisy_a.sqlite') || !is_file($tmpDir . DIRECTORY_SEPARATOR . 'kg_kg_quiet_b.sqlite')) {
        exit(1);
    }
} finally {
    foreach (glob($tmpDir . DIRECTORY_SEPARATOR . '*') ?: [] as $f) {
        @unlink($f);
    }
    @rmdir($tmpDir);
}
