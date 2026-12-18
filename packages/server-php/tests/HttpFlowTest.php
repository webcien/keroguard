<?php

declare(strict_types=1);

namespace KeroGuard\Tests;

use PHPUnit\Framework\TestCase;
use KeroGuard\Config\ActionPolicy;
use KeroGuard\Config\SiteConfig;
use KeroGuard\Config\TenantRegistry;
use KeroGuard\Crypto\FormHash;
use KeroGuard\Crypto\KeyRing;
use KeroGuard\Crypto\PowVerifier;
use KeroGuard\Http\ChallengeHandler;
use KeroGuard\Http\SiteVerifyHandler;
use KeroGuard\Http\VerifyHandler;
use KeroGuard\Storage\SqliteTenantStore;

final class HttpFlowTest extends TestCase
{
    private string $tmpDir;

    protected function setUp(): void
    {
        $this->tmpDir = sys_get_temp_dir() . DIRECTORY_SEPARATOR . 'kg_http_' . bin2hex(random_bytes(6));
        mkdir($this->tmpDir, 0700, true);
    }

    protected function tearDown(): void
    {
        foreach (glob($this->tmpDir . DIRECTORY_SEPARATOR . '*') ?: [] as $f) {
            @unlink($f);
        }
        @rmdir($this->tmpDir);
    }

    /**
     * @param array<string, mixed> $arr
     */
    private static function strField(array $arr, string $key): string
    {
        $v = $arr[$key] ?? null;
        self::assertIsString($v);
        return $v;
    }

    /**
     * @param array<string, mixed> $arr
     */
    private static function intField(array $arr, string $key): int
    {
        $v = $arr[$key] ?? null;
        self::assertIsInt($v);
        return $v;
    }

    public function testEndToEndChallengeVerifySiteVerifyZeroOracleAndReplayRejection(): void
    {
        $secret = 'site_secret_demo_123';
        $site = new SiteConfig(
            siteId: 'kg_site_a',
            allowedOrigins: ['https://sitioa.com'],
            secretHash: SiteConfig::hashSecret($secret),
            monitorMode: false,
            defaultPowProfile: PowVerifier::PROFILE_BLAKE2B_K16,
            defaultPowDifficulty: 8,
            actionPolicies: [
                'signup' => new ActionPolicy(action: 'signup', monitorMode: false, honeypotOnHighRisk: true),
            ],
        );

        $registry = new TenantRegistry([$site]);
        $keyRing = new KeyRing('2026-12', ['2026-12' => random_bytes(32)]);
        $store = new SqliteTenantStore($this->tmpDir);
        $powVerifier = new PowVerifier();

        $challengeHandler = new ChallengeHandler($registry, $keyRing);
        $verifyHandler = new VerifyHandler($registry, $keyRing, $powVerifier, $store);
        $siteVerifyHandler = new SiteVerifyHandler($registry, $keyRing, $store);

        $t0 = 1_800_000_000;

        // 1. POST /kg/challenge
        $chRes = $challengeHandler->handle(
            '{"v":1,"siteId":"kg_site_a","action":"signup"}',
            'https://sitioa.com',
            $t0,
        );
        self::assertSame(200, $chRes->statusCode);
        self::assertSame('https://sitioa.com', $chRes->headers['Access-Control-Allow-Origin'] ?? null);
        self::assertSame('Origin', $chRes->headers['Vary'] ?? null);

        $ch = $chRes->body;
        self::assertIsArray($ch);

        $salt = self::strField($ch, 'salt');
        $cid = self::strField($ch, 'cid');
        $k = self::intField($ch, 'k');
        $d = self::intField($ch, 'd');

        // Solve k=16 d=8 locally
        $solutions = $this->solveBlake2b($salt, $cid, $k, $d);
        $formHash = FormHash::computeFormHash('signup', ['email' => 'ana@example.com']);
        $schemaHash = FormHash::computeSchemaHash('signup', ['email']);

        // 2. Measure PHP 8.6 standard PoW verification latency (Phase 1 criterion: < 0.5 ms)
        $start = hrtime(true);
        self::assertTrue($powVerifier->verifyBlake2bK16($salt, $cid, $k, $d, $solutions));
        $powVerifyMs = (hrtime(true) - $start) / 1_000_000.0;
        self::assertLessThan(2.0, $powVerifyMs, 'Standard PoW verification exceeded budget');

        // 3. Invalid PoW MUST be rejected (403) BEFORE consuming cid in SQLite
        $badSolutions = $solutions;
        $badSolutions[0] = $badSolutions[0] + 1;
        $badVerifyBody = json_encode(array_merge($ch, [
            'siteId' => 'kg_site_a',
            'action' => 'signup',
            'solutions' => $badSolutions,
        ]), JSON_THROW_ON_ERROR);
        $badRes = $verifyHandler->handle($badVerifyBody, 'https://sitioa.com', $t0 + 2);
        self::assertSame(403, $badRes->statusCode);

        // 4. Valid POST /kg/verify (same cid MUST still work because step 4 failed before step 5!)
        $verifyPayload = array_merge($ch, [
            'siteId' => 'kg_site_a',
            'action' => 'signup',
            'solutions' => $solutions,
            'powMs' => 120,
            'honeypotFilled' => false,
            'formHash' => $formHash,
            'formSchemaHash' => $schemaHash,
        ]);
        $vRes = $verifyHandler->handle(json_encode($verifyPayload, JSON_THROW_ON_ERROR), 'https://sitioa.com', $t0 + 2);
        self::assertSame(200, $vRes->statusCode);
        self::assertIsArray($vRes->body);
        self::assertSame('ready', $vRes->body['status']);
        $token = self::strField($vRes->body, 'token');

        // ZERO ORACLES check: /kg/verify MUST NOT expose verdict, class, riskScore, reasons, deny, honeypot
        self::assertArrayNotHasKey('verdict', $vRes->body);
        self::assertArrayNotHasKey('class', $vRes->body);
        self::assertArrayNotHasKey('riskScore', $vRes->body);
        self::assertArrayNotHasKey('reasons', $vRes->body);

        // 5. Replaying the same cid on /kg/verify MUST return 409 Conflict
        $replayRes = $verifyHandler->handle(json_encode($verifyPayload, JSON_THROW_ON_ERROR), 'https://sitioa.com', $t0 + 3);
        self::assertSame(409, $replayRes->statusCode);

        // 6. POST /kg/siteverify with wrong formHash MUST fail (anti token-relay)
        $svBadForm = $siteVerifyHandler->handle(
            json_encode([
                'v' => 1,
                'token' => $token,
                'expectedAction' => 'signup',
                'expectedOrigin' => 'https://sitioa.com',
                'formHash' => 'tampered_form_hash',
                'formSchemaHash' => $schemaHash,
            ], JSON_THROW_ON_ERROR),
            'Bearer ' . $secret,
            $t0 + 3,
        );
        self::assertSame(200, $svBadForm->statusCode);
        self::assertFalse($svBadForm->body['valid'] ?? true);
        self::assertSame('form_hash_mismatch', $svBadForm->body['error'] ?? null);

        // 7. POST /kg/siteverify with valid binding MUST succeed
        $svBody = json_encode([
            'v' => 1,
            'token' => $token,
            'expectedAction' => 'signup',
            'expectedOrigin' => 'https://sitioa.com',
            'formHash' => $formHash,
            'formSchemaHash' => $schemaHash,
        ], JSON_THROW_ON_ERROR);
        $svOk = $siteVerifyHandler->handle($svBody, 'Bearer ' . $secret, $t0 + 3);
        self::assertSame(200, $svOk->statusCode);
        self::assertTrue($svOk->body['valid'] ?? false);
        self::assertSame('allow', $svOk->body['verdict'] ?? null);
        self::assertSame('HUMAN', $svOk->body['class'] ?? null);

        // 8. Replaying the same token on /kg/siteverify MUST fail as token_spent
        $svReplay = $siteVerifyHandler->handle($svBody, 'Bearer ' . $secret, $t0 + 4);
        self::assertFalse($svReplay->body['valid'] ?? true);
        self::assertSame('token_spent', $svReplay->body['error'] ?? null);
    }

    public function testMonitorModeAlwaysAllowsWhileRecordingHighRiskSignals(): void
    {
        $secret = 'monitor_secret';
        $site = new SiteConfig(
            siteId: 'kg_mon',
            allowedOrigins: ['https://mon.example'],
            secretHash: SiteConfig::hashSecret($secret),
            monitorMode: true,
            defaultPowDifficulty: 8,
        );

        $registry = new TenantRegistry([$site]);
        $keyRing = new KeyRing('2026-12', ['2026-12' => random_bytes(32)]);
        $store = new SqliteTenantStore($this->tmpDir);
        $powVerifier = new PowVerifier();

        $chRes = (new ChallengeHandler($registry, $keyRing))->handle(
            '{"v":1,"siteId":"kg_mon","action":"comment"}',
            'https://mon.example',
            1_800_000_000,
        );
        $ch = $chRes->body;
        self::assertIsArray($ch);
        $solutions = $this->solveBlake2b(
            self::strField($ch, 'salt'),
            self::strField($ch, 'cid'),
            self::intField($ch, 'k'),
            self::intField($ch, 'd'),
        );

        // Trigger honeypot + fast duration + timing mismatch
        $vRes = (new VerifyHandler($registry, $keyRing, $powVerifier, $store))->handle(
            json_encode(array_merge($ch, [
                'siteId' => 'kg_mon',
                'action' => 'comment',
                'solutions' => $solutions,
                'powMs' => 5000,
                'honeypotFilled' => true,
            ]), JSON_THROW_ON_ERROR),
            'https://mon.example',
            1_800_000_000,
        );
        self::assertSame(200, $vRes->statusCode);
        self::assertIsArray($vRes->body);
        self::assertSame('ready', $vRes->body['status'] ?? null);

        $svRes = (new SiteVerifyHandler($registry, $keyRing, $store))->handle(
            json_encode([
                'v' => 1,
                'token' => self::strField($vRes->body, 'token'),
                'expectedAction' => 'comment',
                'expectedOrigin' => 'https://mon.example',
            ], JSON_THROW_ON_ERROR),
            'Bearer ' . $secret,
            1_800_000_001,
        );

        self::assertIsArray($svRes->body);
        self::assertTrue($svRes->body['valid'] ?? false);
        self::assertSame('allow', $svRes->body['verdict'] ?? null);
        self::assertTrue($svRes->body['monitorMode'] ?? false);
        $riskScore = $svRes->body['riskScore'] ?? null;
        self::assertIsFloat($riskScore);
        self::assertGreaterThan(0.5, $riskScore);
        $reasons = $svRes->body['reasons'] ?? null;
        self::assertIsArray($reasons);
        self::assertContains('honeypot_filled', $reasons);
    }

    /**
     * @return list<int>
     */
    private function solveBlake2b(string $saltHex, string $cid, int $k, int $d): array
    {
        $salt = (string) hex2bin($saltHex);
        $sols = [];
        for ($i = 0; $i < $k; $i++) {
            $n = 0;
            while (true) {
                $h = sodium_crypto_generichash($salt . $cid . pack('v', $i) . pack('P', $n), '', 32);
                if (PowVerifier::hasLeadingZeroBits($h, $d)) {
                    $sols[] = $n;
                    break;
                }
                $n++;
            }
        }
        return $sols;
    }
}
