<?php

declare(strict_types=1);

namespace KeroGuard\Tests;

use PHPUnit\Framework\TestCase;
use Time\Duration;
use KeroGuard\Engine\TrafficClass;
use KeroGuard\Engine\Verdict;
use KeroGuard\Engine\VerificationResult;
use KeroGuard\Exception\VerificationDeniedException;

final class VerificationResultTest extends TestCase
{
    public function testAssertAllowedPassesForAllowVerdict(): void
    {
        $result = new VerificationResult(
            verdict: Verdict::Allow,
            classification: TrafficClass::Human,
            riskScore: 0.12,
            reasons: ['pow_ok'],
            evaluatedAt: 1_797_458_000,
            elapsed: Duration::fromMilliseconds(2),
        );

        $result->assertAllowed();
        self::assertSame(Verdict::Allow, $result->verdict);
        self::assertSame(2, $result->__debugInfo()['elapsedMs']);
    }

    public function testAssertAllowedThrowsForNonAllowVerdict(): void
    {
        $result = new VerificationResult(
            verdict: Verdict::Deny,
            classification: TrafficClass::BotScript,
            riskScore: 0.99,
            reasons: ['pow_invalid'],
            evaluatedAt: 1_797_458_000,
            elapsed: Duration::fromMilliseconds(1),
        );

        $this->expectException(VerificationDeniedException::class);
        $result->assertAllowed();
    }
}
