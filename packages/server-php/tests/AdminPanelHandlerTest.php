<?php

declare(strict_types=1);

namespace KeroGuard\Tests;

use PHPUnit\Framework\TestCase;
use Time\Duration;
use KeroGuard\Engine\Subgroup;
use KeroGuard\Engine\TrafficClass;
use KeroGuard\Engine\Verdict;
use KeroGuard\Engine\VerificationResult;
use KeroGuard\Http\AdminPanelHandler;
use KeroGuard\Storage\ShadowStatsStore;
use KeroGuard\Storage\SqliteTenantRegistryStore;

final class AdminPanelHandlerTest extends TestCase
{
    private string $tmpDir;

    protected function setUp(): void
    {
        $this->tmpDir = sys_get_temp_dir() . DIRECTORY_SEPARATOR . 'kg_admin_' . bin2hex(random_bytes(6));
        mkdir($this->tmpDir, 0700, true);
    }

    protected function tearDown(): void
    {
        foreach (glob($this->tmpDir . DIRECTORY_SEPARATOR . '*') ?: [] as $f) {
            @unlink($f);
        }
        @rmdir($this->tmpDir);
    }

    public function testReturns404WhenDisabledAnd401WhenUnauthorized(): void
    {
        $reg = new SqliteTenantRegistryStore($this->tmpDir);
        $stats = new ShadowStatsStore($this->tmpDir);

        $disabled = new AdminPanelHandler(false, 'admin-secret', $reg, $stats);
        self::assertSame(404, $disabled->handle('GET', 'Bearer admin-secret')->statusCode);

        $enabled = new AdminPanelHandler(true, 'admin-secret', $reg, $stats);
        self::assertSame(401, $enabled->handle('GET', null)->statusCode);
        self::assertSame(401, $enabled->handle('GET', 'Bearer wrong')->statusCode);
        self::assertSame('[REDACTED]', $enabled->__debugInfo()['adminKey']);
    }

    public function testUpsertsTenantAndReturnsAnonymous30DayAggregates(): void
    {
        $reg = new SqliteTenantRegistryStore($this->tmpDir);
        $stats = new ShadowStatsStore($this->tmpDir);
        $panel = new AdminPanelHandler(true, 'admin-secret', $reg, $stats);

        $saveRes = $panel->handle(
            'POST',
            'Bearer admin-secret',
            json_encode([
                'siteId' => 'kg_shop_mx',
                'allowedOrigins' => ['https://tienda.example.mx'],
                'siteSecret' => 'shop_secret_xyz',
                'monitorMode' => true,
                'optInCollective' => false,
                'failOpenByAction' => ['comment' => true, 'checkout' => false],
            ], JSON_THROW_ON_ERROR),
        );
        self::assertSame(200, $saveRes->statusCode);
        self::assertTrue($saveRes->body['saved'] ?? false);

        // Record anonymous shadow + recovery metrics
        $ver = new VerificationResult(
            verdict: Verdict::Allow,
            classification: TrafficClass::Human,
            riskScore: 0.15,
            reasons: ['pow_ok'],
            evaluatedAt: time(),
            elapsed: Duration::fromMilliseconds(1),
            monitorMode: true,
        );
        $stats->record('kg_shop_mx', Subgroup::KeyboardAt, $ver);
        $stats->recordRecovery('kg_shop_mx', Subgroup::KeyboardAt);

        $getRes = $panel->handle('GET', 'Bearer admin-secret', '', 'kg_shop_mx');
        self::assertSame(200, $getRes->statusCode);
        self::assertIsArray($getRes->body);
        self::assertSame(1, $getRes->body['tenantCount'] ?? 0);
        $agg = $getRes->body['aggregates'] ?? null;
        self::assertIsArray($agg);
        self::assertSame(1, $agg['falsePositiveRecoveryCount'] ?? 0);
    }
}
