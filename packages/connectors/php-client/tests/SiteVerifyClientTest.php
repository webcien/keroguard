<?php

declare(strict_types=1);

namespace KeroGuard\Client\Tests;

use InvalidArgumentException;
use PHPUnit\Framework\TestCase;
use KeroGuard\Client\ClientConfig;
use KeroGuard\Client\SiteVerifyClient;
use KeroGuard\Client\Verdict;

final class SiteVerifyClientTest extends TestCase
{
    public function testEnforcesTimeoutCeilingAndRedactsSecret(): void
    {
        $cfg = new ClientConfig('https://verify.example.com', 'secret-123');
        self::assertSame('[REDACTED]', $cfg->__debugInfo()['siteSecret']);

        $this->expectException(InvalidArgumentException::class);
        new ClientConfig('https://verify.example.com', 'secret-123', timeoutMs: 2500);
    }

    public function testParsesAllowAndHoneypotVerdicts(): void
    {
        $cfg = new ClientConfig('https://verify.example.com', 'secret-123');

        $allowClient = new SiteVerifyClient(
            $cfg,
            static fn (): array => [
                'status' => 200,
                'body' => '{"v":1,"valid":true,"verdict":"allow","class":"HUMAN","riskScore":0.11,"reasons":["pow_ok"],"monitorMode":false}',
            ],
        );

        $res = $allowClient->verify('v4.local.dummy', 'signup', 'https://sitioa.com');
        self::assertTrue($res->valid);
        self::assertTrue($res->shouldAllow());
        self::assertSame(Verdict::Allow, $res->verdict);

        $hpClient = new SiteVerifyClient(
            $cfg,
            static fn (): array => [
                'status' => 200,
                'body' => '{"v":1,"valid":true,"verdict":"honeypot","class":"BOT_SCRIPT","riskScore":0.95,"reasons":["honeypot_hit"],"monitorMode":false}',
            ],
        );

        $hpRes = $hpClient->verify('v4.local.dummy', 'comment', 'https://sitioa.com');
        self::assertTrue($hpRes->isHoneypot());
        self::assertFalse($hpRes->shouldAllow());
    }

    public function testAppliesFailOpenAndFailClosedPoliciesPerAction(): void
    {
        $cfg = new ClientConfig(
            hubBaseUrl: 'https://verify.example.com',
            siteSecret: 'secret-123',
            failOpenByAction: ['comment' => true, 'login' => false],
        );

        $offlineClient = new SiteVerifyClient(
            $cfg,
            static fn (): array => ['status' => 503, 'body' => ''],
        );

        $commentRes = $offlineClient->verify('v4.local.dummy', 'comment', 'https://sitioa.com');
        self::assertTrue($commentRes->shouldAllow());
        self::assertTrue($commentRes->failOpenTriggered);

        $loginRes = $offlineClient->verify('v4.local.dummy', 'login', 'https://sitioa.com');
        self::assertFalse($loginRes->shouldAllow());
        self::assertSame(Verdict::Deny, $loginRes->verdict);
    }
}
