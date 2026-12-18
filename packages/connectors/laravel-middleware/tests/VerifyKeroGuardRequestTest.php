<?php

declare(strict_types=1);

namespace KeroGuard\Middleware\Tests;

use PHPUnit\Framework\TestCase;
use KeroGuard\Client\ClientConfig;
use KeroGuard\Client\SiteVerifyClient;
use KeroGuard\Client\SiteVerifyResult;
use KeroGuard\Middleware\VerifyKeroGuardRequest;

final class VerifyKeroGuardRequestTest extends TestCase
{
    public function testAllowsValidRequestAndPassesCanonicalFormHash(): void
    {
        $capturedBody = '';
        $client = new SiteVerifyClient(
            new ClientConfig('https://verify.example', 'secret-123'),
            static function (string $url, array $headers, string $body) use (&$capturedBody): array {
                $capturedBody = $body;
                return [
                    'status' => 200,
                    'body' => '{"v":1,"valid":true,"verdict":"allow","class":"HUMAN","riskScore":0.12,"reasons":["pow_ok"],"monitorMode":false}',
                ];
            },
        );

        $mw = new VerifyKeroGuardRequest($client, 'https://shop.example');
        $called = false;
        $out = $mw->handleArray(
            ['kg_token' => 'v4.local.demo', 'email' => 'ana@example.com'],
            static function (array $fields, SiteVerifyResult $res) use (&$called): string {
                $called = true;
                return 'allowed:' . $res->verdict->value;
            },
            'signup',
        );

        self::assertTrue($called);
        self::assertSame('allowed:allow', $out);
        self::assertStringContainsString('"formHash":', $capturedBody);
        self::assertStringContainsString('"formSchemaHash":', $capturedBody);
    }

    public function testHoneypotReturnsSilentSuccessWithoutCallingNext(): void
    {
        $client = new SiteVerifyClient(
            new ClientConfig('https://verify.example', 'secret-123'),
            static fn (): array => [
                'status' => 200,
                'body' => '{"v":1,"valid":true,"verdict":"honeypot","class":"BOT_SCRIPT","riskScore":0.95,"reasons":["honeypot_filled"],"monitorMode":false}',
            ],
        );

        $mw = new VerifyKeroGuardRequest($client, 'https://shop.example');
        $called = false;
        $out = $mw->handleArray(
            ['kg_token' => 'v4.local.bot', 'comment' => 'spam'],
            static function () use (&$called): string {
                $called = true;
                return 'should-not-run';
            },
            'comment',
        );

        self::assertFalse($called);
        self::assertIsArray($out);
        self::assertSame(200, $out['status']);
        self::assertTrue($out['discarded']);
    }

    public function testDenyReturns403WithoutCallingNext(): void
    {
        $client = new SiteVerifyClient(
            new ClientConfig('https://verify.example', 'secret-123'),
            static fn (): array => [
                'status' => 200,
                'body' => '{"v":1,"valid":false,"verdict":"deny","error":"token_spent"}',
            ],
        );

        $mw = new VerifyKeroGuardRequest($client, 'https://shop.example');
        $called = false;
        $out = $mw->handleArray(
            ['kg_token' => 'v4.local.spent'],
            static function () use (&$called): string {
                $called = true;
                return 'should-not-run';
            },
            'login',
        );

        self::assertFalse($called);
        self::assertIsArray($out);
        self::assertSame(403, $out['status']);
    }
}
