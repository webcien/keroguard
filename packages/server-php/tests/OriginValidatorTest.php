<?php

declare(strict_types=1);

namespace KeroGuard\Tests;

use PHPUnit\Framework\TestCase;
use KeroGuard\Http\OriginValidator;

final class OriginValidatorTest extends TestCase
{
    public function testNormalizesValidHttpAndHttpsOrigins(): void
    {
        self::assertSame('https://example.com', OriginValidator::normalize('HTTPS://Example.COM:443'));
        self::assertSame('http://keroguard.test:8080', OriginValidator::normalize('http://KeroGuard.Test:8080'));
        self::assertSame('http://example.com', OriginValidator::normalize('http://example.com:80'));
    }

    public function testRejectsMalformedAndDangerousOrigins(): void
    {
        self::assertNull(OriginValidator::normalize(''));
        self::assertNull(OriginValidator::normalize('null'));
        self::assertNull(OriginValidator::normalize('javascript:alert(1)'));
        self::assertNull(OriginValidator::normalize('https://user:pass@example.com'));
        self::assertNull(OriginValidator::normalize('https://example.com/path'));
        self::assertNull(OriginValidator::normalize('https://example.com?a=1'));
        self::assertNull(OriginValidator::normalize('https://example.com#frag'));
    }

    public function testChecksAllowedOriginsSafely(): void
    {
        $allowed = ['https://sitioa.com', 'http://keroguard.test:8080'];
        self::assertTrue(OriginValidator::isAllowed('https://SITIOA.com:443', $allowed));
        self::assertTrue(OriginValidator::isAllowed('http://keroguard.test:8080', $allowed));
        self::assertFalse(OriginValidator::isAllowed('https://sitioa.com.evil.test', $allowed));
    }
}
