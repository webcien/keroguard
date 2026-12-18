<?php

declare(strict_types=1);

namespace KeroGuard\Tests;

use PHPUnit\Framework\TestCase;

final class Blake2bParityTest extends TestCase
{
    public function testSodiumBlake2bMatchesRustCoreWasmVectors(): void
    {
        // Must match packages/core-wasm/src/pow_blake2b.rs tests bit-for-bit
        self::assertSame(
            '0e5751c026e543b2e8ab2eb06099daa1d1e5df47778f7787faab45cdf12fe3a8',
            bin2hex(sodium_crypto_generichash('', '', 32)),
        );
        self::assertSame(
            'bddd813c634239723171ef3fee98579b94964e3bb1cb3e427262c8c068d52319',
            bin2hex(sodium_crypto_generichash('abc', '', 32)),
        );
    }
}
