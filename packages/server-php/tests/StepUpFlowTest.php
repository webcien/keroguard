<?php

declare(strict_types=1);

namespace KeroGuard\Tests;

use PHPUnit\Framework\TestCase;
use KeroGuard\Config\ActionPolicy;
use KeroGuard\Config\SiteConfig;
use KeroGuard\Config\TenantRegistry;
use KeroGuard\Crypto\KeyRing;
use KeroGuard\Crypto\PowVerifier;
use KeroGuard\Crypto\StepUpTicket;
use KeroGuard\Http\ChallengeHandler;
use KeroGuard\Http\SiteVerifyHandler;
use KeroGuard\Http\VerifyHandler;
use KeroGuard\Storage\SqliteTenantStore;

final class StepUpFlowTest extends TestCase
{
    private string $tmpDir;

    protected function setUp(): void
    {
        $this->tmpDir = sys_get_temp_dir() . DIRECTORY_SEPARATOR . 'kg_stepup_' . bin2hex(random_bytes(6));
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

    public function testGrayZoneTriggersChainedStepUpAndAccessiblePowClearsUser(): void
    {
        $secret = 'stepup_secret_123';
        $site = new SiteConfig(
            siteId: 'kg_step',
            allowedOrigins: ['https://step.example'],
            secretHash: SiteConfig::hashSecret($secret),
            monitorMode: false,
            defaultPowDifficulty: 8,
            actionPolicies: [
                'signup' => new ActionPolicy(
                    action: 'signup',
                    allowThreshold: 0.35,
                    blockThreshold: 0.85,
                    monitorMode: false,
                ),
            ],
        );

        $registry = new TenantRegistry([$site]);
        $keyRing = new KeyRing('2026-12', ['2026-12' => random_bytes(32)]);
        $store = new SqliteTenantStore($this->tmpDir);
        $pow = new PowVerifier();

        $chHandler = new ChallengeHandler($registry, $keyRing);
        $vHandler = new VerifyHandler($registry, $keyRing, $pow, $store, stepUpJitterPercent: 100);
        $svHandler = new SiteVerifyHandler($registry, $keyRing, $store);

        $t0 = 1_800_000_000;
        $chRes = $chHandler->handle('{"v":1,"siteId":"kg_step","action":"signup"}', 'https://step.example', $t0);
        $ch = $chRes->body;
        self::assertIsArray($ch);

        $firstCid = self::strField($ch, 'cid');
        $sol1 = $this->solveBlake2b(self::strField($ch, 'salt'), $firstCid, self::intField($ch, 'k'), self::intField($ch, 'd'));

        // Gray-zone request (honeypotFilled pushes score into 0.43..0.60 gray zone, between 0.35 and 0.85)
        $firstVerifyBody = json_encode(array_merge($ch, [
            'siteId' => 'kg_step',
            'action' => 'signup',
            'solutions' => $sol1,
            'powMs' => 110,
            'honeypotFilled' => true,
        ]), JSON_THROW_ON_ERROR);

        $v1 = $vHandler->handle($firstVerifyBody, 'https://step.example', $t0 + 2);
        self::assertSame(200, $v1->statusCode);
        self::assertIsArray($v1->body);
        self::assertSame('step_up', $v1->body['status'] ?? null);
        self::assertArrayNotHasKey('riskScore', $v1->body);
        self::assertArrayNotHasKey('verdict', $v1->body);

        // First cid MUST already be consumed -> replay returns 409
        $replayFirst = $vHandler->handle($firstVerifyBody, 'https://step.example', $t0 + 3);
        self::assertSame(409, $replayFirst->statusCode);

        // Extract chained challenge & ticket
        $chained = $v1->body['challenge'] ?? null;
        self::assertIsArray($chained);
        /** @var array<string, mixed> $chained */
        $chainedCid = self::strField($chained, 'cid');
        self::assertNotSame($firstCid, $chainedCid);
        $ticket = self::strField($v1->body, 'ticket');

        $sol2 = $this->solveBlake2b(
            self::strField($chained, 'salt'),
            $chainedCid,
            self::intField($chained, 'k'),
            self::intField($chained, 'd'),
        );

        // Complete Accessible Cost Path (WCAG 2.2 AA, zero time pressure)
        $v2 = $vHandler->handle(
            json_encode(array_merge($chained, [
                'siteId' => 'kg_step',
                'action' => 'signup',
                'solutions' => $sol2,
                'powMs' => 2400,
                'stepUp' => [
                    'mode' => StepUpTicket::MODE_ACCESSIBLE_POW,
                    'ticket' => $ticket,
                ],
            ]), JSON_THROW_ON_ERROR),
            'https://step.example',
            $t0 + 10,
        );
        self::assertSame(200, $v2->statusCode);
        self::assertIsArray($v2->body);
        self::assertSame('ready', $v2->body['status'] ?? null);

        $sv = $svHandler->handle(
            json_encode([
                'v' => 1,
                'token' => self::strField($v2->body, 'token'),
                'expectedAction' => 'signup',
                'expectedOrigin' => 'https://step.example',
            ], JSON_THROW_ON_ERROR),
            'Bearer ' . $secret,
            $t0 + 12,
        );
        self::assertIsArray($sv->body);
        self::assertTrue($sv->body['valid'] ?? false);
        self::assertSame('allow', $sv->body['verdict'] ?? null);
        $reasons = $sv->body['reasons'] ?? null;
        self::assertIsArray($reasons);
        self::assertContains('step_up_accessible_pow_ok', $reasons);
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
