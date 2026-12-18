<?php

declare(strict_types=1);

namespace KeroGuard\Tests;

use PHPUnit\Framework\TestCase;
use KeroGuard\Http\HealthHandler;

final class HealthHandlerTest extends TestCase
{
    public function testRejectsMissingOrInvalidAdminKey(): void
    {
        $handler = new HealthHandler('super-secret-admin-key', 'sqlite-wal', 3);

        self::assertSame(401, $handler->handle(null)['statusCode']);
        self::assertSame(401, $handler->handle('Basic abc')['statusCode']);
        self::assertSame(401, $handler->handle('Bearer wrong')['statusCode']);
    }

    public function testReturnsOkWithValidAdminKeyAndRedactsDebugInfo(): void
    {
        $handler = new HealthHandler('super-secret-admin-key', 'sqlite-wal', 3);

        $response = $handler->handle('Bearer super-secret-admin-key');
        self::assertSame(200, $response['statusCode']);
        self::assertSame('ok', $response['body']['status']);
        self::assertSame('sqlite-wal', $response['body']['storage']);
        self::assertSame(3, $response['body']['tenants']);

        $debug = $handler->__debugInfo();
        self::assertSame('[REDACTED]', $debug['adminKey']);
    }
}
